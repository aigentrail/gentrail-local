#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;

use crate::analysis::{Analysis, Observations};
use crate::report::{Counts, Coverage, Report, Source};
use crate::scope::Scope;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Component, Path};
use std::time::SystemTime;

pub(crate) const RECORD_BYTES_MAX: usize = 16 << 20;
pub(crate) const FILE_BYTES_MAX: u64 = 512 << 20;
const DEPTH_MAX: u32 = 32;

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
pub(crate) struct Selection {
    sources: Vec<Source>,
    scope: Scope,
    end: DateTime<Utc>,
    presidio_origin: Option<String>,
    pub cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Selection {
    pub(crate) fn new(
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

    pub(crate) fn scope(&self) -> &Scope {
        &self.scope
    }

    pub(crate) fn analyze(self, home: &Path, reading: &dyn Fn(Source)) -> Result<Analysis, String> {
        scan_impl(
            home,
            self.end,
            &self.scope,
            ScanMode::Analyze(Some(&self), None, reading),
        )
    }
}

pub(crate) fn discover(home: &Path) -> Vec<Source> {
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
        diagnostics: crate::fix::Diagnostics::default(),
        projects: Default::default(),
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
    if let Some(history) = &cache.history {
        history.commit_scan()?;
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
        analysis.recommendations = observations.recommendations();
        analysis.ranking = crate::recommendation_state::reconcile(
            &mut history,
            scope,
            &mut analysis.recommendations,
            &analysis.report,
            complete,
        )?;
    }
    if let Ok(registry) = crate::harness::HarnessRegistry::load(&canonical_home) {
        for spec in registry.custom() {
            spec.scan_generic_jsonl(&canonical_home, &mut analysis.report);
        }
    }
    Ok(analysis)
}

// Resolve one component at a time so no intermediate symlink is ever followed.
#[cfg(unix)]
pub(crate) fn open_home(home: &Path) -> io::Result<Dir> {
    let mut directory = Dir::open_ambient_dir("/", cap_std::ambient_authority())?;
    for component in home.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => directory = directory.open_dir_nofollow(name)?,
            _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
        }
    }
    Ok(directory)
}

#[cfg(not(unix))]
pub(crate) fn open_home(_home: &Path) -> io::Result<Dir> {
    // Do not claim special-file race protection on unverified platforms.
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[derive(Default)]
struct Budget {
    prior_files: u32,
    cancelled: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    entries: u32,
    bytes: u64,
}

impl Budget {
    fn check(&self) -> Result<(), String> {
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

struct PendingTranscript {
    name: OsString,
    disk_path: std::path::PathBuf,
    format: TranscriptFormat,
    transcript: cap_std::fs::File,
    wal: Option<cap_std::fs::File>,
    opened_len: u64,
    key: String,
    fingerprint: String,
    cache_key: String,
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
        diagnostics: crate::fix::Diagnostics::default(),
        projects: Default::default(),
    }
}

type ScannedTranscript = Result<
    (
        PendingTranscript,
        Report,
        Option<Vec<crate::history::Event>>,
        u64,
    ),
    String,
>;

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
    match item.format {
        TranscriptFormat::JsonLines => {
            if cached {
                scan_file_records(
                    &mut (&mut item.transcript).take(item.opened_len),
                    source,
                    &mut file_report,
                    &mut bytes,
                    scope,
                    &mut events,
                    None,
                )?;
            } else {
                scan_file(
                    &mut item.transcript,
                    source,
                    &mut file_report,
                    &mut bytes,
                    scope,
                    None,
                )?;
            }
        }
        TranscriptFormat::Sqlite => {
            if item.wal.is_none() || item.opened_len > FILE_BYTES_MAX {
                if crate::agy_database::scan_path(
                    &item.disk_path,
                    &mut file_report,
                    &mut events,
                    None,
                )
                .is_err()
                {
                    file_report.coverage.bound().skipped_files += 1;
                }
            } else {
                let Some(data) = read_blob(&mut item.transcript, &mut bytes)? else {
                    file_report.coverage.bound().skipped_files += 1;
                    return Ok((item, file_report, events, bytes));
                };
                let wal = if let Some(mut wal_file) = item.wal.take() {
                    file_report.coverage.files += 1;
                    let Some(wal_bytes) = read_blob(&mut wal_file, &mut bytes)? else {
                        file_report.coverage.bound().skipped_files += 1;
                        return Ok((item, file_report, events, bytes));
                    };
                    Some(wal_bytes)
                } else {
                    None
                };
                if crate::agy_database::scan(
                    data,
                    wal.as_deref(),
                    &mut file_report,
                    &mut events,
                    None,
                )
                .is_err()
                {
                    file_report.coverage.bound().skipped_files += 1;
                }
            }
        }
    }
    Ok((item, file_report, events, bytes))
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
            let key = crate::history::History::session_key(&cache.relative.join(&name), scope);
            let fingerprint = fingerprint(
                directory,
                &name,
                &opened,
                matches!(format, TranscriptFormat::Sqlite),
            )?;
            // Reuse a whole-file classification across windows. If any outputs
            // were outside consent, only the identical window can reuse it.
            let mut cache_key = fingerprint.clone();
            let mut window_key = None;
            if cache.presidio.is_some() {
                cache_key.push_str(":presidio");
                window_key = Some(format!("{cache_key}:{}", report.window_end_exclusive));
            }
            if let Some(history) = cache.history.as_ref()
                && let Some(enriched) = history.load_enrichments(&key)
                && let Some((coverage, events)) =
                    history.load(&key, &cache_key, window_key.as_deref(), report)?
            {
                if cache.observations.is_some() && events.is_empty() && history.has_events(&key)? {
                    cache.outside_window += 1;
                }
                cache.apply(report, source, &key, &coverage, &events);
                match source {
                    Source::Claude => report.claude.merge_enrichments(&enriched),
                    Source::Codex => report.codex.merge_enrichments(&enriched),
                    Source::Pi => report.pi.merge_enrichments(&enriched),
                    Source::Omp => report.omp.merge_enrichments(&enriched),
                    Source::Agy => report.agy.merge_enrichments(&enriched),
                }
                continue;
            }
            if cache.presidio.is_none() {
                let wal = if matches!(format, TranscriptFormat::Sqlite) {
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
                            Some(file)
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                        Err(_) => return Err("cannot inspect conversation journal".into()),
                    }
                } else {
                    None
                };
                pending.push(PendingTranscript {
                    disk_path: dir_path.join(&name),
                    name,
                    format,
                    transcript,
                    wal,
                    opened_len: opened.len(),
                    key,
                    fingerprint,
                    cache_key,
                });
                continue;
            }
            let mut file_report = report.clone();
            if cache.history.is_some() {
                file_report.claude = Counts::default();
                file_report.codex = Counts::default();
                file_report.pi = Counts::default();
                file_report.omp = Counts::default();
                file_report.agy = Counts::default();
                file_report.coverage = Coverage::default();
                file_report.diagnostics = Default::default();
                file_report.window_start = DateTime::<Utc>::MIN_UTC;
                file_report.window_end_exclusive = DateTime::<Utc>::MAX_UTC;
            }
            let mut events = cache.history.as_ref().map(|_| Vec::new());
            let partial = std::rc::Rc::new(std::cell::Cell::new(false));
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
                TranscriptFormat::JsonLines => {
                    if cache.history.is_some() {
                        scan_file_records(
                            &mut (&mut transcript).take(opened.len()),
                            source,
                            target,
                            &mut budget.bytes,
                            scope,
                            &mut events,
                            detector,
                        )?;
                    } else {
                        scan_file(
                            &mut transcript,
                            source,
                            target,
                            &mut budget.bytes,
                            scope,
                            detector,
                        )?;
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
                    let disk_path = dir_path.join(&name);
                    if opened.len() > FILE_BYTES_MAX {
                        if crate::agy_database::scan_path(&disk_path, target, &mut events, detector)
                            .is_err()
                        {
                            report.coverage.bound().skipped_files += 1;
                            continue;
                        }
                    } else {
                        let Some(data) = read_blob(&mut transcript, &mut budget.bytes)? else {
                            report.coverage.bound().skipped_files += 1;
                            continue;
                        };
                        let mut wal_name = name.clone();
                        wal_name.push("-wal");
                        let wal = match directory.symlink_metadata(&wal_name) {
                            Ok(metadata) => {
                                if !metadata.is_file() || metadata.file_type().is_symlink() {
                                    return Err(
                                        "conversation journal must be a regular file".into()
                                    );
                                }
                                let mut file = open_transcript(directory, &wal_name)
                                    .map_err(|_| "cannot open conversation journal")?;
                                let opened = file
                                    .metadata()
                                    .map_err(|_| "cannot inspect conversation journal")?;
                                if !opened.is_file() {
                                    return Err("invalid conversation journal file".into());
                                }
                                target.coverage.files += 1;
                                let Some(wal) = read_blob(&mut file, &mut budget.bytes)? else {
                                    report.coverage.bound().skipped_files += 1;
                                    continue;
                                };
                                Some(wal)
                            }
                            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                            Err(_) => return Err("cannot inspect conversation journal".into()),
                        };
                        if crate::agy_database::scan(
                            data,
                            wal.as_deref(),
                            target,
                            &mut events,
                            detector,
                        )
                        .is_err()
                        {
                            report.coverage.bound().skipped_files += 1;
                            continue;
                        }
                    }
                }
            }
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
                        file_report.coverage.bound().skipped_files += 1;
                    }
                    cache.apply(report, source, &key, &file_report.coverage, &events);
                    continue;
                }
                if partial.get()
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
                let source_counts = match source {
                    Source::Claude => &file_report.claude,
                    Source::Codex => &file_report.codex,
                    Source::Pi => &file_report.pi,
                    Source::Omp => &file_report.omp,
                    Source::Agy => &file_report.agy,
                };
                history.save_enrichments(&key, source_counts)?;
                cache.apply(
                    report,
                    source,
                    &key,
                    &file_report.coverage,
                    events.as_deref().unwrap_or_default(),
                );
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
            let (item, mut file_report, events, bytes) = result?;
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
                    } else {
                        report.coverage.bound().skipped_files += 1;
                    }
                    continue;
                }
                if file_report.coverage.bounded.is_some() {
                    let mut events = events.unwrap_or_default();
                    if !matches!(scope, Scope::User) {
                        events.clear();
                        file_report.coverage.bound().skipped_files += 1;
                    }
                    cache.apply(report, source, &item.key, &file_report.coverage, &events);
                    continue;
                }
                history.replace(
                    &item.key,
                    &item.cache_key,
                    source,
                    &file_report.coverage,
                    matches!(scope, Scope::User),
                    events.as_deref().unwrap_or_default(),
                )?;
                let source_counts = match source {
                    Source::Claude => &file_report.claude,
                    Source::Codex => &file_report.codex,
                    Source::Pi => &file_report.pi,
                    Source::Omp => &file_report.omp,
                    Source::Agy => &file_report.agy,
                };
                history.save_enrichments(&item.key, source_counts)?;
                cache.apply(
                    report,
                    source,
                    &item.key,
                    &file_report.coverage,
                    events.as_deref().unwrap_or_default(),
                );
                report.claude.merge_enrichments(&file_report.claude);
                report.codex.merge_enrichments(&file_report.codex);
                report.pi.merge_enrichments(&file_report.pi);
                report.omp.merge_enrichments(&file_report.omp);
                report.agy.merge_enrichments(&file_report.agy);
            } else {
                report.merge(&file_report);
            }
        }
    }
    Ok(())
}

fn fingerprint(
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
    let mut result = format!("analysis-v14:{}", stamp(metadata)?);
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
enum TranscriptFormat {
    JsonLines,
    Sqlite,
}

fn transcript_format(name: &OsString, source: Source) -> Option<TranscriptFormat> {
    match Path::new(name).extension()?.to_str()? {
        "jsonl" => Some(TranscriptFormat::JsonLines),
        "db" | "sqlite" | "sqlite3" if source == Source::Agy => Some(TranscriptFormat::Sqlite),
        _ => None,
    }
}

fn excluded_entry(name: &OsString) -> bool {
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

fn read_blob(reader: &mut impl Read, total_bytes: &mut u64) -> Result<Option<Vec<u8>>, String> {
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .map_err(|_| "local scan database read failed")?;
    *total_bytes += data.len() as u64;
    Ok(Some(data))
}

#[cfg(unix)]
fn open_transcript(directory: &Dir, name: &OsString) -> io::Result<cap_std::fs::File> {
    use cap_std::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .follow(FollowSymlinks::No)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    directory.open_with(name, &options)
}

#[cfg(not(unix))]
fn open_transcript(_directory: &Dir, _name: &OsString) -> io::Result<cap_std::fs::File> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn scan_file(
    reader: &mut impl Read,
    source: Source,
    report: &mut Report,
    total_bytes: &mut u64,
    scope: &Scope,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    // A bounded file cannot prove that all attribution metadata stayed in scope.
    // Commit its counts only for user-wide scans, or after complete admission.
    let mut file_report = report.clone();
    scan_file_records(
        reader,
        source,
        &mut file_report,
        total_bytes,
        scope,
        &mut None,
        detector,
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

fn scan_file_records(
    reader: &mut impl Read,
    source: Source,
    report: &mut Report,
    total_bytes: &mut u64,
    scope: &Scope,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    let mut attribution = if matches!(scope, Scope::User) {
        Attribution::Selected
    } else {
        Attribution::Awaiting { skipped: 0 }
    };
    let mut state = crate::records::RecordState::default();
    state.history = history.take();
    state.detector = detector;
    let mut buffer = [0_u8; 8192];
    let mut record = Vec::new();
    let mut skipping_record = false;
    loop {
        let consumed = match reader.read(&mut buffer) {
            Ok(consumed) => consumed,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("local scan transcript read failed".into()),
        };
        *total_bytes += consumed as u64;
        if consumed == 0 {
            if !record.is_empty() {
                match attribution.admit(&record, source, scope, &mut report.coverage)? {
                    Admission::Read => record_line(&mut record, source, &mut state, report)?,
                    Admission::Skip => {}
                    Admission::Outside => return Ok(()),
                }
            }
            if matches!(attribution, Attribution::Awaiting { skipped: 1.. }) {
                report.coverage.unsupported_files += 1;
            }
            *history = state.history.take();
            state.finish(report);
            return Ok(());
        }
        let mut remaining = &buffer[..consumed];
        while !remaining.is_empty() {
            let end = memchr::memchr(b'\n', remaining);
            let newline = end.is_some();
            let content = &remaining[..end.unwrap_or(remaining.len())];
            remaining = &remaining[content.len() + usize::from(newline)..];
            if !skipping_record && record.len() + content.len() >= RECORD_BYTES_MAX {
                report.coverage.bound().oversized_records += 1;
                if !matches!(scope, Scope::User) {
                    return Ok(());
                }
                record.clear();
                let events = state.history.take();
                let detector = state.detector.take();
                state.finish(report);
                state = crate::records::RecordState::default();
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
            record.extend_from_slice(content);
            if newline {
                match attribution.admit(&record, source, scope, &mut report.coverage)? {
                    Admission::Read => record_line(&mut record, source, &mut state, report)?,
                    Admission::Skip => {}
                    Admission::Outside => return Ok(()),
                }
                record.clear();
            }
        }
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
    fn admit(
        &mut self,
        record: &[u8],
        source: Source,
        scope: &Scope,
        coverage: &mut Coverage,
    ) -> Result<Admission, String> {
        if record.iter().all(u8::is_ascii_whitespace) {
            return Ok(Admission::Skip);
        }
        match (scope.includes_session(record, source)?, &mut *self) {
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

fn record_line(
    record: &mut Vec<u8>,
    source: Source,
    state: &mut crate::records::RecordState,
    report: &mut Report,
) -> Result<(), String> {
    if record.last() == Some(&b'\r') {
        record.pop();
    }
    if source == Source::Agy {
        crate::agy::record_json(record, state, report)
    } else {
        state.record(record, source, report)
    }
    .map_err(|_| "local scan record analysis failed".into())
}
