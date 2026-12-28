#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;

use crate::analysis::{Analysis, Observations};
use crate::copies::{Copied, Copies};
pub use crate::hook_files::open_home;
use crate::pii::RECORD_BYTES_MAX;
use crate::report::{Counts, Coverage, Projects, Report, Source};
use crate::scope::Scope;
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

const ANALYSIS_VERSION: &str = "analysis-v44";
const PREFIX_HASH_WINDOW: usize = 4096;
const LINE_READER_CAPACITY: usize = 64 * 1024;
pub(crate) const DEPTH_MAX: u32 = 32;

/// A fixed end remains reproducible. Live rescans advance the exclusive window.
pub fn window_end(end: Option<DateTime<Utc>>) -> Result<DateTime<Utc>, String> {
    let end = match end {
        Some(end) => end,
        None => DateTime::<Utc>::from(SystemTime::now())
            .with_nanosecond(0)
            .ok_or("cannot resolve scan time")?,
    };
    if !(2..=9999).contains(&end.year()) {
        return Err("scan window is outside supported calendar years".into());
    }
    Ok(end)
}

/// Scans only the fixed local session/conversation roots. Errors never contain source data.
pub fn scan(home: &Path, end: DateTime<Utc>) -> Result<Report, String> {
    scan_scoped(home, end, &Scope::User)
}

/// Restricts session attribution without opening paths named inside transcripts.
pub fn scan_scoped(home: &Path, end: DateTime<Utc>, scope: &Scope) -> Result<Report, String> {
    Ok(scan_impl(home, end, scope, ScanMode::ReadOnly)?.report)
}

/// Uses the private local store without retaining transcript text or arguments.
pub fn scan_cached(home: &Path, end: DateTime<Utc>, scope: &Scope) -> Result<Report, String> {
    scan_cached_sources(home, end, scope, None)
}

/// Uses the private local store, restricted to the selected sources when set.
pub fn scan_cached_sources(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    sources: Option<&[Source]>,
) -> Result<Report, String> {
    Ok(scan_impl(home, end, scope, ScanMode::Cached(sources))?.report)
}

pub fn analyze(home: &Path, end: DateTime<Utc>, scope: &Scope) -> Result<Analysis, String> {
    analyze_sources(home, end, scope, None)
}

pub fn analyze_sources(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    sources: Option<&[Source]>,
) -> Result<Analysis, String> {
    scan_impl(home, end, scope, ScanMode::Analyze(None, sources, &|_| {}))
}

/// One approved scan. The scope and source set cannot change independently.
pub struct Selection {
    sources: Vec<Source>,
    scope: Scope,
    end: DateTime<Utc>,
    presidio_origin: Option<String>,
    pub cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Selection {
    pub fn new(
        scope: Scope,
        end: DateTime<Utc>,
        sources: Vec<Source>,
        presidio_origin: Option<&str>,
    ) -> Result<Self, String> {
        if sources.is_empty() || (scope != Scope::User && sources.contains(&Source::Agy)) {
            return Err("Choose session sources available for this scope.".into());
        }
        Ok(Self {
            scope,
            end,
            sources,
            presidio_origin: presidio_origin.map(str::to_owned),
            cancelled: Default::default(),
        })
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn analyze(self, home: &Path, reading: &dyn Fn(Source)) -> Result<Analysis, String> {
        scan_impl(
            home,
            self.end,
            &self.scope,
            ScanMode::Analyze(Some(&self), None, reading),
        )
    }
}

pub fn discover(home: &Path) -> Vec<Source> {
    let Ok(dir) = home.canonicalize().and_then(|path| open_home(&path)) else {
        return Vec::new();
    };
    Source::ALL
        .into_iter()
        .filter(|source| {
            ROOTS
                .iter()
                .any(|(parts, s)| s == source && open_root(&dir, parts).is_ok())
        })
        .collect()
}

const ROOTS: &[(&[&str], Source)] = &[
    (&[".claude", "projects"], Source::Claude),
    (&[".config", "claude", "projects"], Source::Claude),
    (
        &["Library", "Application Support", "Claude", "projects"],
        Source::Claude,
    ),
    (&[".codex", "sessions"], Source::Codex),
    (&[".codex", "archived_sessions"], Source::Codex),
    (&[".config", "codex", "sessions"], Source::Codex),
    (&[".config", "codex", "archived_sessions"], Source::Codex),
    (
        &["Library", "Application Support", "codex", "sessions"],
        Source::Codex,
    ),
    (&[".pi", "agent", "sessions"], Source::Pi),
    (&[".config", "pi", "sessions"], Source::Pi),
    (
        &["Library", "Application Support", "pi", "sessions"],
        Source::Pi,
    ),
    (&[".omp", "agent", "sessions"], Source::Omp),
    (&[".config", "omp", "sessions"], Source::Omp),
    (
        &["Library", "Application Support", "omp", "sessions"],
        Source::Omp,
    ),
    (
        &[".gemini", "antigravity-cli", "conversations"],
        Source::Agy,
    ),
    (&[".gemini", "antigravity", "conversations"], Source::Agy),
];

fn open_root(home: &Dir, components: &[&str]) -> io::Result<Dir> {
    components
        .iter()
        .try_fold(home.try_clone()?, |parent, component| {
            parent.open_dir_nofollow(component)
        })
}

enum ScanMode<'a> {
    ReadOnly,
    Cached(Option<&'a [Source]>),
    Analyze(
        Option<&'a Selection>,
        Option<&'a [Source]>,
        &'a dyn Fn(Source),
    ),
}

fn scan_impl(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    mode: ScanMode<'_>,
) -> Result<Analysis, String> {
    if !home.is_absolute() || home.as_os_str().len() > 4096 {
        return Err("scan home must be an absolute path within 4096 bytes".into());
    }
    if !(2..=9999).contains(&end.year()) {
        return Err("scan window is outside supported calendar years".into());
    }
    let mut report = Report {
        schema_version: 1,
        window_start: end
            .checked_sub_signed(Duration::days(30))
            .ok_or("scan window is outside supported calendar years")?,
        window_end_exclusive: end,
        claude: Counts::default(),
        codex: Counts::default(),
        pi: Counts::default(),
        omp: Counts::default(),
        agy: Counts::default(),
        coverage: Coverage::default(),
        diagnostics: crate::agent::Diagnostics::default(),
        projects: Default::default(),
        by_agent: Default::default(),
        facts: Default::default(),
        problems: Vec::new(),
        verification: None,
    };
    // The explicitly selected home is the authority root, as with Go OpenRoot.
    // Resolve user-selected home aliases once, then deny symlinks while opening
    // the canonical path and every transcript path relative to its handles.
    let canonical_home = home
        .canonicalize()
        .map_err(|_| "cannot open scan home directory")?;
    let mut cache = ScanCache {
        presidio: None,
        history: match mode {
            ScanMode::ReadOnly => None,
            ScanMode::Cached(..) | ScanMode::Analyze(..) => {
                Some(crate::history::History::open(&canonical_home)?)
            }
        },
        observations: matches!(mode, ScanMode::Analyze(..)).then(Observations::default),
        relative: std::path::PathBuf::new(),
        outside_window: 0,
        copies: Copies::default(),
    };
    let (selection, allowed_sources) = match mode {
        ScanMode::ReadOnly => (None, None),
        ScanMode::Cached(sources) => (None, sources),
        ScanMode::Analyze(plan, sources, _) => {
            (plan, plan.map(|p| p.sources.as_slice()).or(sources))
        }
    };
    if selection.is_none_or(|plan| plan.presidio_origin.is_some()) {
        let settings = match &cache.history {
            Some(history) => crate::presidio::Settings::load(&history.connection)?,
            None => crate::presidio::Settings::read(&canonical_home)?,
        };
        if let Some(plan) = selection
            && settings.scan_origin() != plan.presidio_origin.as_deref()
        {
            return Err("Presidio settings changed. Review scan access again.".into());
        }
        cache.presidio = settings
            .scan_origin()
            .map(crate::presidio::Client::new)
            .transpose()?;
    }
    let home = open_home(&canonical_home).map_err(|_| "cannot open scan home directory")?;
    // Avoid a durable SQLite commit for every changed transcript.
    if let Some(history) = &cache.history {
        if let Some(observations) = &mut cache.observations {
            observations.begin_tracking(&report, &crate::impact::tracking(history, scope)?);
        }
        history.begin_scan()?;
    }
    let mut budget = Budget {
        cancelled: selection.map(|p| p.cancelled.clone()),
        ..Default::default()
    };
    let mut total = Coverage::default();
    let mut diagnostics = crate::agent::Diagnostics::default();
    let mut all_sources = true;
    for source in Source::ALL {
        if allowed_sources.is_some_and(|s| !s.contains(&source)) {
            // Missing optional agents don't invalidate every comparison.
            // An omitted available or inaccessible source still prevents resolution.
            if (source != Source::Agy || matches!(scope, Scope::User))
                && ROOTS.iter().any(|(parts, agent)| {
                    if *agent != source {
                        return false;
                    }
                    match open_root(&home, parts) {
                        Ok(_) => true,
                        Err(e) => e.kind() != io::ErrorKind::NotFound,
                    }
                })
            {
                all_sources = false;
            }
            continue;
        }
        let mut roots = 0;
        cache.outside_window = 0;
        budget.prior_files = total.files;
        let paths: Vec<std::path::PathBuf> = ROOTS
            .iter()
            .filter(|(_, agent)| *agent == source)
            .map(|(components, _)| components.iter().collect())
            .collect();
        cache.copies = Copies::find(
            &home,
            &paths,
            source,
            scope,
            &(report.window_start..end),
            cache.history.as_ref(),
            &budget,
        )?;
        for &(components, _) in ROOTS.iter().filter(|(_, s)| *s == source) {
            budget.check()?;
            match open_root(&home, components) {
                Ok(root) => {
                    roots += 1;
                    if let ScanMode::Analyze(_, _, reading) = mode {
                        reading(source);
                    }
                    cache.relative = components.iter().collect();
                    let root_path = canonical_home.join(&cache.relative);
                    scan_directory(
                        &root,
                        &root_path,
                        1,
                        source,
                        &mut report,
                        &mut budget,
                        scope,
                        &mut cache,
                    )?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // XDG Codex roots are aliases, not additional required sources.
                    if !components.starts_with(&[".config", "codex"]) {
                        report.coverage.missing_roots += 1;
                    }
                }
                Err(_) => report.coverage.unreadable_entries += 1,
            }
        }
        let c = std::mem::take(&mut report.coverage);
        crate::history::merge_coverage(&mut total, &c);
        report.by_agent.insert(
            source,
            crate::report::AgentDetail {
                coverage: c.clone(),
                diagnostics: report.diagnostics.clone(),
                plan_limit: (source == Source::Claude)
                    .then(|| crate::plan_limits::claude(&canonical_home))
                    .flatten()
                    // Both are whole seconds, and this one can be from just now.
                    .filter(|limit| (report.window_start..=end).contains(&limit.recorded_at)),
            },
        );
        diagnostics.merge(std::mem::take(&mut report.diagnostics));
        if selection.is_some() {
            total.by_source.insert(
                source,
                crate::report::SourceCoverage {
                    roots,
                    files: c.files,
                    unsupported: c.unsupported_files,
                    outside_scope: c.outside_scope_files,
                    unreadable: c.unreadable_entries,
                    skipped_records: c.invalid_records
                        + c.unsupported_records
                        + c.undated_records
                        + c.unattributed_records,
                    invalid_records: c.invalid_records,
                    unsupported_records: c.unsupported_records,
                    undated_records: c.undated_records,
                    unattributed_records: c.unattributed_records,
                    outside_window: cache.outside_window,
                    unknown: c.unknown_tool_outcomes,
                    unmatched: c.unmatched_tool_results,
                    unresolved: c.unresolved_tool_calls,
                    limited: c.bounded.is_some(),
                },
            );
        }
    }
    budget.check()?;
    report.coverage = total;
    report.diagnostics = diagnostics;
    if let Some(history) = &cache.history {
        history.commit_scan()?;
        report.problems = crate::findings::build(&report);
        let checks = report.facts.checks.iter();
        report.verification = Some(crate::verification::summarize(
            checks.map(|(agent, checks)| (*agent, checks)),
        ));
    }
    let mut analysis = Analysis::from(report);
    if let (Some(mut history), Some(observations)) = (cache.history, cache.observations) {
        let coverage = &analysis.report.coverage;
        let samples = observations.impact_samples();
        let complete = all_sources
            && !coverage.uncertain()
            && samples.iter().any(|sample| sample.sessions > 0);
        analysis.sessions_by_agent = samples
            .iter()
            .map(|sample| (sample.source, sample.sessions))
            .collect();
        crate::impact::record(
            &mut history,
            scope,
            &analysis.report,
            &samples,
            observations.follow_up(),
            complete,
        )?;
        crate::problem_changes::record(
            &mut history,
            scope,
            &analysis.report,
            all_sources && !coverage.has_read_gaps(),
        )?;
        if all_sources && !coverage.has_read_gaps() {
            crate::side_check::record(&history, scope, &analysis.report)?;
        }
        analysis.about = observations.about();
        analysis.recommendations = observations.recommendations();
        analysis.ranking = crate::recommendation_state::reconcile(
            &mut history,
            scope,
            &mut analysis.recommendations,
            &analysis.report,
            &analysis.about,
            complete,
        )?;
        crate::analysis::withhold(&mut analysis);
    }
    if let Ok(registry) = crate::harness::HarnessRegistry::load(&canonical_home) {
        for spec in registry.custom() {
            spec.scan_generic_jsonl(&canonical_home, &mut analysis.report);
        }
    }
    Ok(analysis)
}

#[derive(Default)]
pub(crate) struct Budget {
    prior_files: u32,
    cancelled: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    entries: u32,
    bytes: u64,
}

impl Budget {
    pub(crate) fn check(&self) -> Result<(), String> {
        if self
            .cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        {
            return Err("Scan cancelled. No new session summaries saved.".into());
        }
        Ok(())
    }
}

#[derive(Default)]
struct ScanCache {
    presidio: Option<crate::presidio::Client>,
    history: Option<crate::history::History>,
    relative: std::path::PathBuf,
    observations: Option<Observations>,
    outside_window: u32,
    /// Records that another session file already has.
    copies: Copies,
}

impl ScanCache {
    fn apply(
        &mut self,
        report: &mut Report,
        source: Source,
        key: &str,
        coverage: &Coverage,
        events: &[crate::history::Event],
    ) {
        let window = report.window_start..report.window_end_exclusive;
        let events_in_window = events.iter().filter(|e| window.contains(&e.timestamp));
        report.facts.add_approvals(source, events_in_window);
        if let Some(observations) = &mut self.observations {
            // Fresh files contain all dates. Cache hits already filter events in SQL.
            if !events.is_empty()
                && !events.iter().any(|event| {
                    (report.window_start..report.window_end_exclusive).contains(&event.timestamp)
                })
            {
                self.outside_window += 1;
            }
            observations.session(source, key, report, events);
        }
        crate::history::apply(report, source, coverage, events);
    }
}

enum PendingResume {
    JsonLines {
        offset: u64,
        cursor: crate::history::TailCursor,
        prior_enrichments: Counts,
        prior_events: Vec<crate::history::Event>,
    },
    Sqlite(crate::agy_database::SqliteResume),
}

struct PendingTranscript {
    name: OsString,
    disk_path: std::path::PathBuf,
    format: TranscriptFormat,
    transcript: cap_std::fs::File,
    identity: Option<(u64, u64)>,
    has_wal: bool,
    opened_len: u64,
    key: String,
    fingerprint: String,
    cache_key: String,
    resume: Option<PendingResume>,
    copied: Arc<Copied>,
}

/// The part of a session file that this scan reads.
struct SessionFile<'a> {
    path: &'a Path,
    format: TranscriptFormat,
    transcript: &'a mut cap_std::fs::File,
    len: u64,
    copied: &'a Copied,
}

impl PendingTranscript {
    fn file(&mut self) -> SessionFile<'_> {
        SessionFile {
            path: &self.disk_path,
            format: self.format,
            transcript: &mut self.transcript,
            len: self.opened_len,
            copied: &self.copied,
        }
    }
}

impl SessionFile<'_> {
    /// Adds the totals of this file that aren't events. `counts` and `projects`
    /// cover all dates, so a session that crosses the edge of the report window
    /// is read once more.
    fn merge_totals(
        self,
        report: &mut Report,
        counts: &Counts,
        projects: &Projects,
        source: Source,
        scope: &Scope,
    ) -> Result<(), String> {
        let window = report.window_start..report.window_end_exclusive;
        let spans = || projects.values().filter_map(|metrics| metrics.span);
        if spans().all(|(first, last)| window.contains(&first) && window.contains(&last)) {
            source_counts_mut(report, source).merge_enrichments(counts);
            report.merge_projects(projects);
            report.facts.add(source, projects);
            return Ok(());
        }
        if spans().all(|(first, last)| last < window.start || first >= window.end) {
            return Ok(());
        }
        let mut selected = empty_file_report(report, false);
        match self.format {
            TranscriptFormat::JsonLines | TranscriptFormat::Compressed => {
                self.transcript
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| READ_FAILED)?;
                let mut reader = self.format.reader(self.transcript, self.len);
                scan_file(
                    &mut reader,
                    source,
                    self.path,
                    &mut selected,
                    &mut 0,
                    scope,
                    None,
                    self.copied,
                )?;
            }
            TranscriptFormat::Sqlite => {
                crate::agy_database::scan_path(self.path, &mut selected, &mut None, None)?;
            }
        }
        source_counts_mut(report, source).merge_enrichments(source_counts(&selected, source));
        report.merge_projects(&selected.projects);
        report.facts.add(source, &selected.projects);
        Ok(())
    }
}

struct ScannedPayload {
    item: PendingTranscript,
    file_report: Report,
    events: Option<Vec<crate::history::Event>>,
    bytes: u64,
    resumed: bool,
    base_history_len: usize,
    modified_history_indices: Vec<usize>,
    next_cursor: Option<crate::history::TailCursor>,
}

impl ScannedPayload {
    /// One damaged file must not stop the scan or add part of a session.
    fn damaged(item: PendingTranscript, template: &Report, cached: bool, bytes: u64) -> Self {
        let mut file_report = empty_file_report(template, cached);
        file_report.coverage.bound().skipped_files = 1;
        Self {
            item,
            file_report,
            events: cached.then(Vec::new),
            bytes,
            resumed: false,
            base_history_len: 0,
            modified_history_indices: Vec::new(),
            next_cursor: None,
        }
    }
}

fn empty_file_report(template: &Report, cached: bool) -> Report {
    Report {
        schema_version: template.schema_version,
        window_start: if cached {
            DateTime::<Utc>::MIN_UTC
        } else {
            template.window_start
        },
        window_end_exclusive: if cached {
            DateTime::<Utc>::MAX_UTC
        } else {
            template.window_end_exclusive
        },
        claude: Counts::default(),
        codex: Counts::default(),
        pi: Counts::default(),
        omp: Counts::default(),
        agy: Counts::default(),
        coverage: Coverage::default(),
        diagnostics: crate::agent::Diagnostics::default(),
        projects: Default::default(),
        by_agent: Default::default(),
        facts: Default::default(),
        problems: Vec::new(),
        verification: None,
    }
}

type ScannedTranscript = Result<ScannedPayload, String>;

fn source_counts(report: &Report, source: Source) -> &Counts {
    match source {
        Source::Claude => &report.claude,
        Source::Codex => &report.codex,
        Source::Pi => &report.pi,
        Source::Omp => &report.omp,
        Source::Agy => &report.agy,
    }
}

fn source_counts_mut(report: &mut Report, source: Source) -> &mut Counts {
    match source {
        Source::Claude => &mut report.claude,
        Source::Codex => &mut report.codex,
        Source::Pi => &mut report.pi,
        Source::Omp => &mut report.omp,
        Source::Agy => &mut report.agy,
    }
}

/// Ties the files of omp subagents to their session.
fn place_sessions(report: &mut Report, source: Source, path: &Path) {
    if source == Source::Omp {
        let projects = report.projects.values_mut();
        for checks in projects.flat_map(|project| &mut project.checks) {
            checks.place(path);
        }
    }
}

fn process_pending_transcript(
    mut item: PendingTranscript,
    template: &Report,
    source: Source,
    scope: &Scope,
    cached: bool,
) -> ScannedTranscript {
    let mut file_report = empty_file_report(template, cached);
    let mut events = cached.then(Vec::new);
    let mut bytes = 0_u64;
    let mut resumed = false;
    let mut base_history_len = 0_usize;
    let mut modified_history_indices = Vec::new();
    let mut next_cursor = None;
    match item.format {
        TranscriptFormat::JsonLines | TranscriptFormat::Compressed => {
            if cached {
                let (read_len, jsonl_resume) = match item.resume.take() {
                    Some(PendingResume::JsonLines {
                        offset,
                        cursor,
                        prior_enrichments,
                        prior_events,
                    }) => (
                        item.opened_len.saturating_sub(offset),
                        Some(JsonLinesResume {
                            cursor,
                            prior_enrichments,
                            prior_events,
                        }),
                    ),
                    _ => (item.opened_len, None),
                };
                resumed = jsonl_resume.is_some();
                base_history_len = jsonl_resume.as_ref().map_or(0, |r| r.prior_events.len());
                let scanned = scan_file_records_impl(
                    &mut item.format.reader(&mut item.transcript, read_len),
                    source,
                    &item.disk_path,
                    &mut file_report,
                    &mut bytes,
                    scope,
                    &mut events,
                    None,
                    jsonl_resume,
                    &item.copied,
                );
                let outcome = match scanned {
                    Err(error) if item.format.is_damaged(&error) => {
                        return Ok(ScannedPayload::damaged(item, template, cached, bytes));
                    }
                    outcome => outcome?,
                };
                modified_history_indices = outcome.modified_history_indices;
                if matches!(item.format, TranscriptFormat::JsonLines)
                    && outcome.ended_with_newline
                    && outcome.attribution_selected
                    && item.opened_len > 0
                    && file_report.coverage.bounded.is_none()
                    && let Some((dev, ino)) = item.identity
                    && let Ok((head_len, head_hash, tail_len, tail_hash)) =
                        file_prefix_hashes(&mut item.transcript, item.opened_len)
                {
                    next_cursor = Some(crate::history::TailCursor {
                        schema_version: crate::history::TAIL_CURSOR_SCHEMA_VERSION,
                        analysis_version: ANALYSIS_VERSION.to_owned(),
                        kind: crate::history::TailKind::JsonLines {
                            dev,
                            ino,
                            offset: item.opened_len,
                            head_len,
                            head_hash,
                            tail_len,
                            tail_hash,
                        },
                        attribution_selected: true,
                        copied: item.copied.name(item.opened_len),
                        core_counts: crate::history::CoreCounts::from_counts(source_counts(
                            &file_report,
                            source,
                        )),
                        pre_finish_coverage: outcome.pre_finish_coverage,
                        state: outcome.state,
                    });
                }
            } else {
                let scanned = scan_file(
                    &mut item.format.reader(&mut item.transcript, u64::MAX),
                    source,
                    &item.disk_path,
                    &mut file_report,
                    &mut bytes,
                    scope,
                    None,
                    &item.copied,
                );
                match scanned {
                    Err(error) if item.format.is_damaged(&error) => {
                        return Ok(ScannedPayload::damaged(item, template, cached, bytes));
                    }
                    scanned => scanned?,
                }
            }
        }
        TranscriptFormat::Sqlite => {
            let sqlite_resume = match item.resume.take() {
                Some(PendingResume::Sqlite(r)) => Some(r),
                _ => None,
            };
            match crate::agy_database::scan_path_incremental(
                &item.disk_path,
                &mut file_report,
                &mut events,
                None,
                sqlite_resume,
            ) {
                Ok(outcome) => {
                    resumed = outcome.resumed;
                    base_history_len = outcome.base_history_len;
                    modified_history_indices = outcome.modified_history_indices;
                    if cached
                        && let Some((dev, ino)) = item.identity
                        && let Some(tail) = outcome.tail_state
                    {
                        next_cursor = Some(crate::history::TailCursor {
                            schema_version: crate::history::TAIL_CURSOR_SCHEMA_VERSION,
                            analysis_version: ANALYSIS_VERSION.to_owned(),
                            kind: crate::history::TailKind::SqliteAgy {
                                dev,
                                ino,
                                last_idx: tail.last_idx,
                                prefix_count: tail.prefix_count,
                                prefix_payload_bytes: tail.prefix_payload_bytes,
                                last_row_hash: tail.last_row_hash,
                            },
                            attribution_selected: true,
                            copied: String::new(),
                            core_counts: crate::history::CoreCounts::from_counts(&file_report.agy),
                            pre_finish_coverage: tail.pre_finish_coverage,
                            state: tail.state,
                        });
                    }
                    if item.has_wal {
                        file_report.coverage.files += 1;
                    }
                }
                Err(_) => {
                    if item.has_wal {
                        file_report.coverage.files += 1;
                    }
                    file_report.coverage.bound().skipped_files += 1;
                }
            }
        }
    }
    place_sessions(&mut file_report, source, &item.disk_path);
    Ok(ScannedPayload {
        item,
        file_report,
        events,
        bytes,
        resumed,
        base_history_len,
        modified_history_indices,
        next_cursor,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_directory(
    directory: &Dir,
    dir_path: &Path,
    depth: u32,
    source: Source,
    report: &mut Report,
    budget: &mut Budget,
    scope: &Scope,
    cache: &mut ScanCache,
) -> Result<(), String> {
    let entries = match directory.entries() {
        Ok(entries) => entries,
        Err(_) => {
            report.coverage.unreadable_entries += 1;
            return Ok(());
        }
    };
    let mut names: Vec<OsString> = Vec::new();
    for entry in entries {
        budget.entries += 1;
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(_) => report.coverage.unreadable_entries += 1,
        }
    }
    names.sort_unstable();
    let mut pending: Vec<PendingTranscript> = Vec::new();
    for name in names {
        budget.check()?;
        if excluded_entry(&name) {
            continue;
        }
        let metadata = match directory.symlink_metadata(&name) {
            Ok(metadata) => metadata,
            Err(_) => {
                report.coverage.unreadable_entries += 1;
                continue;
            }
        };
        if metadata.file_type().is_symlink() {
            report.coverage.unreadable_entries += 1;
        } else if metadata.is_dir() {
            // Native Antigravity conversation databases are immediate children.
            // Do not treat attachment, backup, or ancillary trees as sessions.
            if source == Source::Agy {
                continue;
            }
            if depth == DEPTH_MAX {
                report.coverage.bound().traversal_limited = true;
                continue;
            }
            match directory.open_dir_nofollow(&name) {
                Ok(child) => {
                    cache.relative.push(&name);
                    let result = scan_directory(
                        &child,
                        &dir_path.join(&name),
                        depth + 1,
                        source,
                        report,
                        budget,
                        scope,
                        cache,
                    );
                    cache.relative.pop();
                    result?;
                }
                Err(_) => report.coverage.unreadable_entries += 1,
            }
        } else if let Some(format) = transcript_format(&name, source) {
            if !metadata.is_file() {
                report.coverage.unreadable_entries += 1;
                continue;
            }
            let plain = name.to_str().and_then(crate::compressed::plain_name);
            // Both exist for a moment while Codex compresses a session.
            if plain.is_some_and(|plain| directory.symlink_metadata(plain).is_ok()) {
                continue;
            }
            let mut transcript = match open_transcript(directory, &name) {
                Ok(file) => file,
                Err(_) => {
                    report.coverage.unreadable_entries += 1;
                    continue;
                }
            };
            let opened = match transcript.metadata() {
                Ok(metadata) if metadata.is_file() => metadata,
                _ => {
                    report.coverage.unreadable_entries += 1;
                    continue;
                }
            };
            report.coverage.files += 1;
            if source == Source::Agy && !matches!(scope, Scope::User) {
                report.coverage.unsupported_files += 1;
                continue;
            }
            let session = cache
                .relative
                .join(plain.map_or(name.as_os_str(), |plain| plain.as_ref()));
            let key = crate::history::History::session_key(&session, scope);
            let fingerprint = fingerprint(
                directory,
                &name,
                &opened,
                matches!(format, TranscriptFormat::Sqlite),
            )?;
            // Reuse a whole-file classification across windows. If any outputs
            // were outside consent, only the identical window can reuse it.
            let mut cache_key = fingerprint.clone();
            // The original or a fork can appear later, which moves the shared records
            // from one file to the other.
            let copied = cache.copies.of(&session);
            let copies = copied.name(u64::MAX);
            if !copies.is_empty() {
                cache_key.push_str(&format!(":copies:{copies}"));
            }
            let mut window_key = None;
            if cache.presidio.is_some() {
                cache_key.push_str(":presidio");
                window_key = Some(format!("{cache_key}:{}", report.window_end_exclusive));
            }
            if let Some(history) = cache.history.as_ref() {
                if cache.observations.is_none() {
                    if let Some(enriched) = history.apply_cached_summary(
                        &key,
                        &cache_key,
                        window_key.as_deref(),
                        source,
                        report,
                    )? {
                        SessionFile {
                            path: &dir_path.join(&name),
                            format,
                            transcript: &mut transcript,
                            len: opened.len(),
                            copied: &copied,
                        }
                        .merge_totals(
                            report,
                            &enriched.counts,
                            &enriched.projects,
                            source,
                            scope,
                        )?;
                        continue;
                    }
                } else if let Some((coverage, events, enriched)) = history.load_with_enrichments(
                    &key,
                    &cache_key,
                    window_key.as_deref(),
                    report,
                )? {
                    if events.is_empty() && history.has_events(&key)? {
                        cache.outside_window += 1;
                    }
                    cache.apply(report, source, &key, &coverage, &events);
                    SessionFile {
                        path: &dir_path.join(&name),
                        format,
                        transcript: &mut transcript,
                        len: opened.len(),
                        copied: &copied,
                    }
                    .merge_totals(
                        report,
                        &enriched.counts,
                        &enriched.projects,
                        source,
                        scope,
                    )?;
                    continue;
                }
            }
            if cache.presidio.is_none() {
                let has_wal = if matches!(format, TranscriptFormat::Sqlite) {
                    let mut journal_name = name.clone();
                    journal_name.push("-journal");
                    match directory.symlink_metadata(&journal_name) {
                        Ok(_) => {
                            report.coverage.unsupported_files += 1;
                            continue;
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return Err("cannot inspect conversation journal".into()),
                    }
                    let mut wal_name = name.clone();
                    wal_name.push("-wal");
                    match directory.symlink_metadata(&wal_name) {
                        Ok(metadata) => {
                            if !metadata.is_file() || metadata.file_type().is_symlink() {
                                return Err("conversation journal must be a regular file".into());
                            }
                            let file = open_transcript(directory, &wal_name)
                                .map_err(|_| "cannot open conversation journal")?;
                            let opened = file
                                .metadata()
                                .map_err(|_| "cannot inspect conversation journal")?;
                            if !opened.is_file() {
                                return Err("invalid conversation journal file".into());
                            }
                            true
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                        Err(_) => return Err("cannot inspect conversation journal".into()),
                    }
                } else {
                    false
                };
                let identity = file_identity(&opened);
                let resume = cache.history.as_ref().and_then(|history| {
                    prepare_resume(
                        history,
                        &key,
                        format,
                        identity,
                        opened.len(),
                        &mut transcript,
                        &copied,
                    )
                });
                pending.push(PendingTranscript {
                    disk_path: dir_path.join(&name),
                    name,
                    format,
                    transcript,
                    identity,
                    has_wal,
                    opened_len: opened.len(),
                    key,
                    fingerprint,
                    cache_key,
                    resume,
                    copied,
                });
                continue;
            }
            let mut file_report = if cache.history.is_some() {
                empty_file_report(report, true)
            } else {
                report.clone()
            };
            let mut events = cache.history.as_ref().map(|_| Vec::new());
            let partial = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let detector = cache
                .presidio
                .clone()
                .map(|client| crate::records::ScanDetector {
                    client,
                    window: report.window_start..report.window_end_exclusive,
                    partial: partial.clone(),
                });
            let target = &mut file_report;
            match format {
                TranscriptFormat::JsonLines | TranscriptFormat::Compressed => {
                    let scanned = if cache.history.is_some() {
                        scan_file_records(
                            &mut format.reader(&mut transcript, opened.len()),
                            source,
                            &dir_path.join(&name),
                            target,
                            &mut budget.bytes,
                            scope,
                            &mut events,
                            detector,
                            &copied,
                        )
                    } else {
                        scan_file(
                            &mut format.reader(&mut transcript, u64::MAX),
                            source,
                            &dir_path.join(&name),
                            target,
                            &mut budget.bytes,
                            scope,
                            detector,
                            &copied,
                        )
                    };
                    match scanned {
                        Err(error) if format.is_damaged(&error) => {
                            report.coverage.bound().skipped_files += 1;
                            continue;
                        }
                        scanned => scanned?,
                    }
                }
                TranscriptFormat::Sqlite => {
                    let mut journal_name = name.clone();
                    journal_name.push("-journal");
                    match directory.symlink_metadata(&journal_name) {
                        Ok(_) => {
                            report.coverage.unsupported_files += 1;
                            continue;
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return Err("cannot inspect conversation journal".into()),
                    }
                    let mut wal_name = name.clone();
                    wal_name.push("-wal");
                    match directory.symlink_metadata(&wal_name) {
                        Ok(metadata) => {
                            if !metadata.is_file() || metadata.file_type().is_symlink() {
                                return Err("conversation journal must be a regular file".into());
                            }
                            let file = open_transcript(directory, &wal_name)
                                .map_err(|_| "cannot open conversation journal")?;
                            let opened_wal = file
                                .metadata()
                                .map_err(|_| "cannot inspect conversation journal")?;
                            if !opened_wal.is_file() {
                                return Err("invalid conversation journal file".into());
                            }
                            target.coverage.files += 1;
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return Err("cannot inspect conversation journal".into()),
                    }
                    let disk_path = dir_path.join(&name);
                    if crate::agy_database::scan_path(&disk_path, target, &mut events, detector)
                        .is_err()
                    {
                        report.coverage.bound().skipped_files += 1;
                        continue;
                    }
                }
            }
            place_sessions(&mut file_report, source, &dir_path.join(&name));
            if let Some(history) = cache.history.as_mut() {
                let after = transcript
                    .metadata()
                    .map_err(|_| "cannot inspect scanned transcript")?;
                if fingerprint
                    != self::fingerprint(
                        directory,
                        &name,
                        &after,
                        matches!(format, TranscriptFormat::Sqlite),
                    )?
                {
                    // Live agents append while we scan. Use only the initial JSONL
                    // prefix for this report and never cache a moving target.
                    if matches!(format, TranscriptFormat::JsonLines)
                        && after.len() > opened.len()
                        && file_report.coverage.bounded.is_none()
                        && matches!(scope, Scope::User)
                    {
                        cache.apply(
                            report,
                            source,
                            &key,
                            &file_report.coverage,
                            events.as_deref().unwrap_or_default(),
                        );
                        SessionFile {
                            path: &dir_path.join(&name),
                            format,
                            transcript: &mut transcript,
                            len: opened.len(),
                            copied: &copied,
                        }
                        .merge_totals(
                            report,
                            source_counts(&file_report, source),
                            &file_report.projects,
                            source,
                            scope,
                        )?;
                    } else {
                        report.coverage.bound().skipped_files += 1;
                    }
                    continue;
                }
                if file_report.coverage.bounded.is_some() {
                    // Never cache a result truncated by this scan's shared byte budget.
                    let mut events = events.unwrap_or_default();
                    if !matches!(scope, Scope::User) {
                        events.clear();
                        file_report.coverage.bound().skipped_files = 1;
                    }
                    cache.apply(report, source, &key, &file_report.coverage, &events);
                    if matches!(scope, Scope::User) {
                        SessionFile {
                            path: &dir_path.join(&name),
                            format,
                            transcript: &mut transcript,
                            len: opened.len(),
                            copied: &copied,
                        }
                        .merge_totals(
                            report,
                            source_counts(&file_report, source),
                            &file_report.projects,
                            source,
                            scope,
                        )?;
                    }
                    continue;
                }
                if partial.load(std::sync::atomic::Ordering::Relaxed)
                    && let Some(window_key) = window_key
                {
                    cache_key = window_key;
                }
                history.replace(
                    &key,
                    &cache_key,
                    source,
                    &file_report.coverage,
                    matches!(scope, Scope::User),
                    events.as_deref().unwrap_or_default(),
                )?;
                history.save_enrichments(
                    &key,
                    source_counts(&file_report, source),
                    &file_report.projects,
                )?;
                cache.apply(
                    report,
                    source,
                    &key,
                    &file_report.coverage,
                    events.as_deref().unwrap_or_default(),
                );
                SessionFile {
                    path: &dir_path.join(&name),
                    format,
                    transcript: &mut transcript,
                    len: opened.len(),
                    copied: &copied,
                }
                .merge_totals(
                    report,
                    source_counts(&file_report, source),
                    &file_report.projects,
                    source,
                    scope,
                )?;
            } else {
                *report = file_report;
            }
        }
    }
    if !pending.is_empty() {
        let cached = cache.history.is_some();
        let template = empty_file_report(report, false);
        let workers = std::thread::available_parallelism()
            .map_or(4, usize::from)
            .min(pending.len());
        let results: Vec<ScannedTranscript> = if workers <= 1 {
            pending
                .into_iter()
                .map(|item| process_pending_transcript(item, &template, source, scope, cached))
                .collect()
        } else {
            let total_items = pending.len();
            let out: Vec<std::sync::Mutex<Option<ScannedTranscript>>> = (0..total_items)
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let out_ref = &out;
            let template_ref = &template;
            let queue = std::sync::Mutex::new(
                pending
                    .into_iter()
                    .enumerate()
                    .collect::<std::collections::VecDeque<_>>(),
            );
            std::thread::scope(|s| {
                for _ in 0..workers {
                    let queue = &queue;
                    s.spawn(move || {
                        loop {
                            let next_item = {
                                let Ok(mut guard) = queue.lock() else {
                                    break;
                                };
                                guard.pop_front()
                            };
                            let Some((idx, item)) = next_item else {
                                break;
                            };
                            let res = process_pending_transcript(
                                item,
                                template_ref,
                                source,
                                scope,
                                cached,
                            );
                            if let Ok(mut slot) = out_ref[idx].lock() {
                                *slot = Some(res);
                            }
                        }
                    });
                }
            });
            out.into_iter()
                .filter_map(|m| m.into_inner().ok().flatten())
                .collect()
        };
        for result in results {
            let ScannedPayload {
                mut item,
                mut file_report,
                events,
                bytes,
                resumed,
                base_history_len,
                modified_history_indices,
                next_cursor,
            } = result?;
            budget.bytes += bytes;
            if let Some(history) = cache.history.as_mut() {
                let after = item
                    .transcript
                    .metadata()
                    .map_err(|_| "cannot inspect scanned transcript")?;
                if item.fingerprint
                    != self::fingerprint(
                        directory,
                        &item.name,
                        &after,
                        matches!(item.format, TranscriptFormat::Sqlite),
                    )?
                {
                    if matches!(item.format, TranscriptFormat::JsonLines)
                        && after.len() > item.opened_len
                        && file_report.coverage.bounded.is_none()
                        && matches!(scope, Scope::User)
                    {
                        cache.apply(
                            report,
                            source,
                            &item.key,
                            &file_report.coverage,
                            events.as_deref().unwrap_or_default(),
                        );
                        item.file().merge_totals(
                            report,
                            source_counts(&file_report, source),
                            &file_report.projects,
                            source,
                            scope,
                        )?;
                    } else {
                        report.coverage.bound().skipped_files += 1;
                    }
                    continue;
                }
                if file_report.coverage.bounded.is_some() {
                    let mut events = events.unwrap_or_default();
                    if !matches!(scope, Scope::User) {
                        events.clear();
                        file_report.coverage.bound().skipped_files = 1;
                    }
                    cache.apply(report, source, &item.key, &file_report.coverage, &events);
                    if matches!(scope, Scope::User) {
                        item.file().merge_totals(
                            report,
                            source_counts(&file_report, source),
                            &file_report.projects,
                            source,
                            scope,
                        )?;
                    }
                    continue;
                }
                let slice = events.as_deref().unwrap_or_default();
                let appended = resumed
                    && history
                        .append_tail(
                            &item.key,
                            &item.cache_key,
                            &file_report.coverage,
                            slice,
                            base_history_len,
                            &modified_history_indices,
                        )
                        .is_ok();
                if !appended {
                    history.replace(
                        &item.key,
                        &item.cache_key,
                        source,
                        &file_report.coverage,
                        matches!(scope, Scope::User),
                        slice,
                    )?;
                }
                history.save_enrichments(
                    &item.key,
                    source_counts(&file_report, source),
                    &file_report.projects,
                )?;
                if let Some(cursor) = &next_cursor {
                    history.save_tail_cursor(&item.key, cursor)?;
                } else {
                    history.clear_tail_cursor(&item.key)?;
                }
                cache.apply(report, source, &item.key, &file_report.coverage, slice);
                item.file().merge_totals(
                    report,
                    source_counts(&file_report, source),
                    &file_report.projects,
                    source,
                    scope,
                )?;
            } else {
                report.merge(&file_report);
            }
        }
    }
    Ok(())
}

pub(crate) fn fingerprint(
    directory: &Dir,
    name: &OsString,
    metadata: &cap_std::fs::Metadata,
    sqlite: bool,
) -> Result<String, String> {
    fn stamp(metadata: &cap_std::fs::Metadata) -> Result<String, String> {
        let modified = metadata
            .modified()
            .map_err(|_| "cannot inspect transcript modification time")?
            .into_std();
        let elapsed = modified
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| "invalid transcript modification time")?;
        Ok(format!(
            "{}:{}:{}",
            metadata.len(),
            elapsed.as_secs(),
            elapsed.subsec_nanos()
        ))
    }
    // Project metadata may follow an unattributed preamble.
    let mut result = format!("{ANALYSIS_VERSION}:{}", stamp(metadata)?);
    if sqlite {
        for suffix in ["-wal", "-journal"] {
            let mut sidecar = name.clone();
            sidecar.push(suffix);
            match directory.symlink_metadata(&sidecar) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    result.push_str(&format!(":{suffix}:{}", stamp(&metadata)?));
                }
                Ok(_) => return Err("conversation journal must be a regular file".into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => result.push_str(":absent"),
                Err(_) => return Err("cannot inspect conversation journal".into()),
            }
        }
    }
    Ok(result)
}

#[derive(Clone, Copy)]
pub(crate) enum TranscriptFormat {
    JsonLines,
    Compressed,
    Sqlite,
}

const READ_FAILED: &str = "local scan transcript read failed";

impl TranscriptFormat {
    /// The first `len` bytes of the file, as the agent wrote them.
    pub(crate) fn reader<'a>(
        self,
        file: &'a mut cap_std::fs::File,
        len: u64,
    ) -> Box<dyn Read + 'a> {
        let file = file.take(len);
        match self {
            Self::Compressed => Box::new(crate::compressed::Decoder::new(BufReader::new(file))),
            Self::JsonLines | Self::Sqlite => Box::new(file),
        }
    }

    fn is_damaged(self, error: &str) -> bool {
        matches!(self, Self::Compressed) && error == READ_FAILED
    }
}

pub(crate) fn transcript_format(name: &OsString, source: Source) -> Option<TranscriptFormat> {
    let compressed = name.to_str().and_then(crate::compressed::plain_name);
    if source == Source::Codex && compressed.is_some() {
        return Some(TranscriptFormat::Compressed);
    }
    match Path::new(name).extension()?.to_str()? {
        "jsonl" => Some(TranscriptFormat::JsonLines),
        "db" | "sqlite" | "sqlite3" if source == Source::Agy => Some(TranscriptFormat::Sqlite),
        _ => None,
    }
}

pub(crate) fn excluded_entry(name: &OsString) -> bool {
    let lowercase = name.to_string_lossy().to_ascii_lowercase();
    lowercase == ".env"
        || lowercase.starts_with(".env.")
        || matches!(
            lowercase.trim_start_matches('.').split('.').next(),
            Some(
                "auth"
                    | "credential"
                    | "credentials"
                    | "secret"
                    | "secrets"
                    | "token"
                    | "tokens"
                    | "config"
                    | "settings"
                    | "api_key"
                    | "apikey"
                    | "keys"
                    | "oauth"
            )
        )
}

pub(crate) fn open_transcript(directory: &Dir, name: &OsString) -> io::Result<cap_std::fs::File> {
    let mut options = crate::hook_files::private_options();
    options.read(true);
    directory.open_with(name, &options)
}

#[cfg(unix)]
fn file_identity(metadata: &cap_std::fs::Metadata) -> Option<(u64, u64)> {
    use cap_std::fs::MetadataExt as _;
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn file_identity(_metadata: &cap_std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

fn file_prefix_hashes(
    file: &mut cap_std::fs::File,
    offset: u64,
) -> io::Result<(u32, [u8; 32], u32, [u8; 32])> {
    use sha2::{Digest, Sha256};
    let head_len = offset.min(PREFIX_HASH_WINDOW as u64) as usize;
    let mut buf = [0_u8; PREFIX_HASH_WINDOW];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut buf[..head_len])?;
    let head_hash: [u8; 32] = Sha256::digest(&buf[..head_len]).into();
    let (tail_len, tail_hash) = if offset <= PREFIX_HASH_WINDOW as u64 {
        (head_len, head_hash)
    } else {
        let tail_len = PREFIX_HASH_WINDOW;
        file.seek(SeekFrom::Start(offset - tail_len as u64))?;
        file.read_exact(&mut buf[..tail_len])?;
        (tail_len, Sha256::digest(&buf[..tail_len]).into())
    };
    Ok((head_len as u32, head_hash, tail_len as u32, tail_hash))
}

fn prepare_resume(
    history: &crate::history::History,
    key: &str,
    format: TranscriptFormat,
    identity: Option<(u64, u64)>,
    opened_len: u64,
    transcript: &mut cap_std::fs::File,
    copied: &Copied,
) -> Option<PendingResume> {
    let (dev, ino) = identity?;
    let cursor = history.load_tail_cursor(key, ANALYSIS_VERSION)?;
    if !cursor.attribution_selected {
        return None;
    }
    match (format, &cursor.kind) {
        (
            TranscriptFormat::JsonLines,
            &crate::history::TailKind::JsonLines {
                dev: cdev,
                ino: cino,
                offset,
                head_len,
                head_hash,
                tail_len,
                tail_hash,
            },
        ) => {
            if dev != cdev
                || ino != cino
                || offset == 0
                || opened_len <= offset
                || cursor.copied != copied.name(offset)
            {
                return None;
            }
            let verified =
                file_prefix_hashes(transcript, offset)
                    .ok()
                    .is_some_and(|(hl, hh, tl, th)| {
                        hl == head_len && hh == head_hash && tl == tail_len && th == tail_hash
                    });
            if !verified {
                let _ = transcript.seek(SeekFrom::Start(0));
                return None;
            }
            let Some(prior_enrichments) = history.load_enrichments(key).map(|e| e.counts) else {
                let _ = transcript.seek(SeekFrom::Start(0));
                return None;
            };
            let Ok(prior_events) = history.all_events(key) else {
                let _ = transcript.seek(SeekFrom::Start(0));
                return None;
            };
            if transcript.seek(SeekFrom::Start(offset)).is_err() {
                let _ = transcript.seek(SeekFrom::Start(0));
                return None;
            }
            Some(PendingResume::JsonLines {
                offset,
                cursor,
                prior_enrichments,
                prior_events,
            })
        }
        (
            TranscriptFormat::Sqlite,
            &crate::history::TailKind::SqliteAgy {
                dev: cdev,
                ino: cino,
                last_idx,
                prefix_count,
                prefix_payload_bytes,
                last_row_hash,
            },
        ) => {
            if dev != cdev || ino != cino || last_idx < 0 {
                return None;
            }
            let prior_enrichments = history.load_enrichments(key)?.counts;
            let prior_events = history.all_events(key).ok()?;
            Some(PendingResume::Sqlite(crate::agy_database::SqliteResume {
                last_idx,
                prefix_count,
                prefix_payload_bytes,
                last_row_hash,
                core_counts: cursor.core_counts,
                prior_enrichments,
                pre_finish_coverage: cursor.pre_finish_coverage,
                state: cursor.state,
                prior_events,
            }))
        }
        _ => None,
    }
}

struct JsonLinesResume {
    cursor: crate::history::TailCursor,
    prior_enrichments: Counts,
    prior_events: Vec<crate::history::Event>,
}

struct JsonLinesScanOutcome {
    ended_with_newline: bool,
    attribution_selected: bool,
    pre_finish_coverage: Coverage,
    state: crate::records::RecordState,
    modified_history_indices: Vec<usize>,
}

#[allow(clippy::too_many_arguments)]
fn scan_file(
    reader: &mut impl Read,
    source: Source,
    path: &Path,
    report: &mut Report,
    total_bytes: &mut u64,
    scope: &Scope,
    detector: Option<crate::records::ScanDetector>,
    copied: &Copied,
) -> Result<(), String> {
    // A bounded file cannot prove that all attribution metadata stayed in scope.
    // Commit its counts only for user-wide scans, or after complete admission.
    let mut file_report = report.clone();
    scan_file_records(
        reader,
        source,
        path,
        &mut file_report,
        total_bytes,
        scope,
        &mut None,
        detector,
        copied,
    )?;
    if !matches!(scope, Scope::User) && file_report.coverage.bounded != report.coverage.bounded {
        let skipped_before = report
            .coverage
            .bounded
            .as_ref()
            .map_or(0, |bounds| bounds.skipped_files);
        report.coverage.bounded = file_report.coverage.bounded;
        report.coverage.bound().skipped_files = skipped_before + 1;
    } else {
        *report = file_report;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_file_records(
    reader: &mut impl Read,
    source: Source,
    path: &Path,
    report: &mut Report,
    total_bytes: &mut u64,
    scope: &Scope,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
    copied: &Copied,
) -> Result<(), String> {
    scan_file_records_impl(
        reader,
        source,
        path,
        report,
        total_bytes,
        scope,
        history,
        detector,
        None,
        copied,
    )
    .map(|_| ())
}

#[allow(clippy::too_many_arguments)]
fn scan_file_records_impl(
    reader: &mut impl Read,
    source: Source,
    path: &Path,
    report: &mut Report,
    total_bytes: &mut u64,
    scope: &Scope,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
    resume: Option<JsonLinesResume>,
    copied: &Copied,
) -> Result<JsonLinesScanOutcome, String> {
    // Where the next byte and the current record are in the file.
    let mut position = resume
        .as_ref()
        .map_or(0, |resume| resume.cursor.kind.offset());
    let mut start = position;
    let (mut attribution, mut state) = if let Some(resume) = resume {
        report.coverage = resume.cursor.pre_finish_coverage;
        let counts = source_counts_mut(report, source);
        resume.cursor.core_counts.apply_to(counts);
        counts.merge_enrichments(&resume.prior_enrichments);
        let mut state = resume.cursor.state;
        state.base_history_len = resume.prior_events.len();
        state.modified_history_indices.clear();
        state.history = Some(resume.prior_events);
        state.detector = detector;
        (Attribution::Selected, state)
    } else {
        let attribution = if matches!(scope, Scope::User) {
            Attribution::Selected
        } else {
            Attribution::Awaiting { skipped: 0 }
        };
        let mut state = crate::records::RecordState::default();
        if source == Source::Omp {
            state.place(path);
        }
        state.history = history.take();
        state.detector = detector;
        (attribution, state)
    };
    let mut buf_reader = BufReader::with_capacity(LINE_READER_CAPACITY, reader);
    let outside = |state, report: &Report| JsonLinesScanOutcome {
        ended_with_newline: false,
        attribution_selected: false,
        pre_finish_coverage: report.coverage.clone(),
        state,
        modified_history_indices: Vec::new(),
    };
    let mut record = Vec::new();
    let mut skipping_record = false;
    let mut last_byte: Option<u8> = None;
    loop {
        let available = match buf_reader.fill_buf() {
            Ok(buf) => buf,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(READ_FAILED.into()),
        };
        if available.is_empty() {
            state.is_copy = copied.contains(start);
            if !record.is_empty()
                && !process_jsonl_record(
                    &mut attribution,
                    &record,
                    source,
                    scope,
                    &mut state,
                    report,
                )?
            {
                return Ok(outside(state, report));
            }
            match attribution {
                Attribution::Awaiting { .. } if state.is_away() => {
                    report.coverage.outside_scope_files += 1;
                }
                Attribution::Awaiting { skipped: 1.. } => {
                    report.coverage.unsupported_files += 1;
                }
                _ => {}
            }
            *history = state.history.take();
            let modified_history_indices = std::mem::take(&mut state.modified_history_indices);
            let pre_finish_coverage = report.coverage.clone();
            state.finish(report);
            return Ok(JsonLinesScanOutcome {
                ended_with_newline: last_byte == Some(b'\n'),
                attribution_selected: matches!(attribution, Attribution::Selected),
                pre_finish_coverage,
                state,
                modified_history_indices,
            });
        }
        // Fast path: process complete lines directly from the BufReader slice
        // without copying into `record`.
        let mut consumed = 0_usize;
        while consumed < available.len() {
            let remaining = &available[consumed..];
            let end = memchr::memchr(b'\n', remaining);
            let newline = end.is_some();
            let content = &remaining[..end.unwrap_or(remaining.len())];
            let step = content.len() + usize::from(newline);
            consumed += step;
            *total_bytes += step as u64;
            state.is_copy = copied.contains(start);
            position += step as u64;
            if newline {
                start = position;
            }
            if step > 0 {
                last_byte = Some(if newline {
                    b'\n'
                } else {
                    content[content.len() - 1]
                });
            }
            if !skipping_record && record.len() + content.len() >= RECORD_BYTES_MAX {
                report.coverage.bound().oversized_records += 1;
                if !matches!(scope, Scope::User) {
                    return Ok(outside(state, report));
                }
                record.clear();
                let events = state.history.take();
                let detector = state.detector.take();
                state.mark_unreadable();
                state.finish(report);
                state = state.after_unreadable();
                state.history = events;
                state.detector = detector;
                skipping_record = true;
            }
            if skipping_record {
                if newline {
                    skipping_record = false;
                }
                continue;
            }
            if newline && record.is_empty() {
                if !process_jsonl_record(
                    &mut attribution,
                    content,
                    source,
                    scope,
                    &mut state,
                    report,
                )? {
                    return Ok(outside(state, report));
                }
            } else {
                record.extend_from_slice(content);
                if newline {
                    let keep = process_jsonl_record(
                        &mut attribution,
                        &record,
                        source,
                        scope,
                        &mut state,
                        report,
                    )?;
                    record.clear();
                    if !keep {
                        return Ok(outside(state, report));
                    }
                }
            }
        }
        buf_reader.consume(consumed);
    }
}

enum Attribution {
    Awaiting { skipped: u64 },
    Selected,
}

enum Admission {
    Read,
    Skip,
    Outside,
}

impl Attribution {
    fn apply(
        &mut self,
        included: Option<bool>,
        coverage: &mut Coverage,
    ) -> Result<Admission, String> {
        match (included, &mut *self) {
            (Some(true), Self::Awaiting { skipped }) => {
                // Never replay preamble text into analysis or a detector.
                coverage.unattributed_records += *skipped;
                *self = Self::Selected;
                Ok(Admission::Read)
            }
            (None, Self::Awaiting { skipped }) => {
                *skipped += 1;
                Ok(Admission::Skip)
            }
            (Some(false), Self::Awaiting { .. }) => {
                coverage.outside_scope_files += 1;
                Ok(Admission::Outside)
            }
            (Some(false), Self::Selected) => {
                Err("session working directory changed outside selected scope".into())
            }
            (_, Self::Selected) => Ok(Admission::Read),
        }
    }
}

/// Admit and record one JSONL line in a single JSON parse. Returns `Ok(false)`
/// when the session is outside the requested scope and the caller should stop.
fn process_jsonl_record(
    attribution: &mut Attribution,
    raw: &[u8],
    source: Source,
    scope: &Scope,
    state: &mut crate::records::RecordState,
    report: &mut Report,
) -> Result<bool, String> {
    use crate::records::{ParsedLine, Place};
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(true);
    }
    let record = raw.strip_suffix(b"\r").unwrap_or(raw);
    if source == Source::Agy {
        let included = scope.includes_session(record, source)?;
        return match attribution.apply(included, &mut report.coverage)? {
            Admission::Read => {
                crate::agy::record_json(record, state, report)
                    .map_err(|_| "local scan record analysis failed".to_owned())?;
                Ok(true)
            }
            Admission::Skip => Ok(true),
            Admission::Outside => Ok(false),
        };
    }
    let parsed = crate::records::parse_line(record)
        .map_err(|_| "local scan record analysis failed".to_owned())?;
    let admission = if matches!(scope, Scope::User) {
        Admission::Read
    } else {
        let place = match &parsed {
            ParsedLine::Entry(entry) => {
                let included = entry
                    .scope_directory(source)
                    .and_then(|directory| scope.admits_directory(directory.as_deref()));
                state.place_in_scope(entry, source, included)?
            }
            ParsedLine::Null | ParsedLine::Invalid => {
                Place::Decides(scope.includes_session(record, source)?)
            }
        };
        match place {
            Place::Decides(included) => attribution.apply(included, &mut report.coverage)?,
            Place::Away | Place::Unclear => {
                report.coverage.unattributed_records += u64::from(matches!(place, Place::Unclear));
                // Running totals still need it as their baseline.
                state.is_copy = true;
                Admission::Read
            }
        }
    };
    match admission {
        Admission::Read => {
            state
                .record_parsed(record, parsed, source, report)
                .map_err(|_| "local scan record analysis failed".to_owned())?;
            Ok(true)
        }
        Admission::Skip => Ok(true),
        Admission::Outside => Ok(false),
    }
}
