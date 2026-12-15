#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;

use crate::report::{Counts, Coverage, Report, Source};
use crate::scope::Scope;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Component, Path};
use std::time::SystemTime;

// Large screenshots and long-lived sessions are common, but scans stay bounded.
pub(crate) const RECORD_BYTES_MAX: usize = 16 << 20;
const FILE_BYTES_MAX: u64 = 512 << 20;
const TOTAL_BYTES_MAX: u64 = 4 << 30;
const ENTRIES_MAX: u32 = 100_000;
const FILES_MAX: u32 = 10_000;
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
    };
    // The explicitly selected home is the authority root, as with Go OpenRoot.
    // Resolve user-selected home aliases once, then deny symlinks while opening
    // the canonical path and every transcript path relative to its handles.
    let canonical_home = home
        .canonicalize()
        .map_err(|_| "cannot open scan home directory")?;
    let home = open_home(&canonical_home).map_err(|_| "cannot open scan home directory")?;
    let mut budget = Budget::default();
    for (components, source) in [
        (&[".claude", "projects"][..], Source::Claude),
        (&[".codex", "sessions"][..], Source::Codex),
        (&[".codex", "archived_sessions"][..], Source::Codex),
        (&[".pi", "agent", "sessions"][..], Source::Pi),
        (&[".config", "pi", "sessions"][..], Source::Pi),
        (&[".omp", "agent", "sessions"][..], Source::Omp),
        (&[".config", "omp", "sessions"][..], Source::Omp),
        (
            &[".gemini", "antigravity-cli", "conversations"][..],
            Source::Agy,
        ),
    ] {
        let root = components
            .iter()
            .fold(home.try_clone(), |parent, component| {
                parent.and_then(|parent| parent.open_dir_nofollow(component))
            });
        match root {
            Ok(root) => scan_directory(&root, 1, source, &mut report, &mut budget, scope)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.coverage.missing_roots += 1;
            }
            Err(_) => report.coverage.unreadable_entries += 1,
        }
    }
    Ok(report)
}

// Resolve one component at a time so no intermediate symlink is ever followed.
#[cfg(unix)]
fn open_home(home: &Path) -> io::Result<Dir> {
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
fn open_home(_home: &Path) -> io::Result<Dir> {
    // Do not claim special-file race protection on unverified platforms.
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[derive(Default)]
struct Budget {
    entries: u32,
    bytes: u64,
}

fn scan_directory(
    directory: &Dir,
    depth: u32,
    source: Source,
    report: &mut Report,
    budget: &mut Budget,
    scope: &Scope,
) -> Result<(), String> {
    let entries = match directory.entries() {
        Ok(entries) => entries,
        Err(_) => {
            report.coverage.unreadable_entries += 1;
            return Ok(());
        }
    };
    let mut names: Vec<OsString> = Vec::new();
    // Bound the listing before sorting, including entries whose metadata fails.
    for entry in entries {
        if budget.entries == ENTRIES_MAX {
            report.coverage.bound().traversal_limited = true;
            break;
        }
        budget.entries += 1;
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(_) => report.coverage.unreadable_entries += 1,
        }
    }
    names.sort_unstable();
    for name in names {
        if report.coverage.files == FILES_MAX || budget.bytes >= TOTAL_BYTES_MAX {
            report.coverage.bound().traversal_limited = true;
            break;
        }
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
                Ok(child) => scan_directory(&child, depth + 1, source, report, budget, scope)?,
                Err(_) => report.coverage.unreadable_entries += 1,
            }
        } else if let Some(format) = transcript_format(&name, source) {
            if !metadata.is_file() {
                report.coverage.unreadable_entries += 1;
                continue;
            }
            if metadata.len() > FILE_BYTES_MAX {
                report.coverage.bound().skipped_files += 1;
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
            if opened.len() > FILE_BYTES_MAX {
                report.coverage.bound().skipped_files += 1;
                continue;
            }
            report.coverage.files += 1;
            if source == Source::Agy && !matches!(scope, Scope::User) {
                report.coverage.unsupported_files += 1;
                continue;
            }
            match format {
                TranscriptFormat::JsonLines => {
                    scan_file(&mut transcript, source, report, &mut budget.bytes, scope)?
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
                    let Some(data) = read_blob(&mut transcript, &mut budget.bytes)? else {
                        report.coverage.bound().skipped_files += 1;
                        continue;
                    };
                    let mut wal_name = name.clone();
                    wal_name.push("-wal");
                    let wal = match directory.symlink_metadata(&wal_name) {
                        Ok(metadata) => {
                            if !metadata.is_file() || metadata.file_type().is_symlink() {
                                return Err("conversation journal must be a regular file".into());
                            }
                            if metadata.len() > FILE_BYTES_MAX || report.coverage.files == FILES_MAX
                            {
                                report.coverage.bound().skipped_files += 1;
                                continue;
                            }
                            let mut file = open_transcript(directory, &wal_name)
                                .map_err(|_| "cannot open conversation journal")?;
                            let opened = file
                                .metadata()
                                .map_err(|_| "cannot inspect conversation journal")?;
                            if !opened.is_file() {
                                return Err("invalid conversation journal file".into());
                            }
                            if opened.len() > FILE_BYTES_MAX {
                                report.coverage.bound().skipped_files += 1;
                                continue;
                            }
                            report.coverage.files += 1;
                            let Some(wal) = read_blob(&mut file, &mut budget.bytes)? else {
                                report.coverage.bound().skipped_files += 1;
                                continue;
                            };
                            Some(wal)
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                        Err(_) => return Err("cannot inspect conversation journal".into()),
                    };
                    crate::agy_database::scan(data, wal.as_deref(), report)?;
                }
            }
        }
    }
    Ok(())
}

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
    if *total_bytes > TOTAL_BYTES_MAX {
        return Ok(None);
    }
    let mut data = Vec::new();
    reader
        .take((FILE_BYTES_MAX + 1).min(TOTAL_BYTES_MAX - *total_bytes + 1))
        .read_to_end(&mut data)
        .map_err(|_| "local scan database read failed")?;
    *total_bytes += data.len() as u64;
    if data.len() as u64 > FILE_BYTES_MAX || *total_bytes > TOTAL_BYTES_MAX {
        return Ok(None);
    }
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
) -> Result<(), String> {
    // A bounded file cannot prove that all attribution metadata stayed in scope.
    // Commit its counts only for user-wide scans, or after complete admission.
    let mut file_report = report.clone();
    scan_file_records(reader, source, &mut file_report, total_bytes, scope)?;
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
) -> Result<(), String> {
    if *total_bytes > TOTAL_BYTES_MAX {
        report.coverage.bound().skipped_files += 1;
        return Ok(());
    }
    let mut selected = matches!(scope, Scope::User);
    let mut state = crate::records::RecordState::default();
    let mut file_bytes = 0_u64;
    let mut buffer = [0_u8; 8192];
    let mut record = Vec::new();
    let mut skipping_record = false;
    loop {
        // Read at most one byte beyond either budget, to distinguish EOF from
        // overflow without consuming another transcript-sized chunk.
        let read_max = (buffer.len() as u64)
            .min(FILE_BYTES_MAX - file_bytes + 1)
            .min(TOTAL_BYTES_MAX - *total_bytes + 1) as usize;
        let consumed = match reader.read(&mut buffer[..read_max]) {
            Ok(consumed) => consumed,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("local scan transcript read failed".into()),
        };
        file_bytes += consumed as u64;
        *total_bytes += consumed as u64;
        if file_bytes > FILE_BYTES_MAX || *total_bytes > TOTAL_BYTES_MAX {
            report.coverage.bound().skipped_files += 1;
            report.coverage.unresolved_tool_calls += state.unresolved_calls();
            return Ok(());
        }
        if consumed == 0 {
            if !record.is_empty() {
                if !select_record(&record, source, scope, &mut selected, report)? {
                    return Ok(());
                }
                record_line(&mut record, source, &mut state, report)?;
            }
            report.coverage.unresolved_tool_calls += state.unresolved_calls();
            return Ok(());
        }
        for part in buffer[..consumed].split_inclusive(|byte| *byte == b'\n') {
            let newline = part.last() == Some(&b'\n');
            let content = if newline {
                &part[..part.len() - 1]
            } else {
                part
            };
            if !skipping_record && record.len() + content.len() >= RECORD_BYTES_MAX {
                report.coverage.bound().oversized_records += 1;
                if !matches!(scope, Scope::User) {
                    return Ok(());
                }
                record.clear();
                report.coverage.unresolved_tool_calls += state.unresolved_calls();
                state = crate::records::RecordState::default();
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
                if !select_record(&record, source, scope, &mut selected, report)? {
                    return Ok(());
                }
                record_line(&mut record, source, &mut state, report)?;
                record.clear();
            }
        }
    }
}

fn select_record(
    record: &[u8],
    source: Source,
    scope: &Scope,
    selected: &mut bool,
    report: &mut Report,
) -> Result<bool, String> {
    if matches!(scope, Scope::User) || record.iter().all(u8::is_ascii_whitespace) {
        return Ok(true);
    }
    match (scope.includes_session(record, source)?, *selected) {
        (Some(true), _) => {
            *selected = true;
            Ok(true)
        }
        (Some(false), false) => Ok(false),
        (Some(false), true) => {
            Err("session working directory changed outside selected scope".into())
        }
        (None, true) => Ok(true),
        (None, false) => {
            report.coverage.unsupported_files += 1;
            Ok(false)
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
