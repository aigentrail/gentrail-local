//! Local-only, content-free history. No transcript strings cross this boundary.
#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
use crate::report::{Counts, Coverage, Report, Source};
use crate::scope::Scope;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

pub(crate) const EVENTS_MAX: usize = 200_000;
const DATABASE_ERROR: &str = "cannot read or update local history";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub timestamp: DateTime<Utc>,
    pub counts: Counts,
    #[serde(skip)]
    pub(crate) diagnostics: crate::fix::Diagnostics,
    #[serde(skip)]
    pub(crate) patterns: Vec<crate::analysis::Pattern>,
}

impl Event {
    pub(crate) fn delta(timestamp: DateTime<Utc>, before: &Counts, after: &Counts) -> Self {
        Self {
            timestamp,
            diagnostics: Default::default(),
            patterns: Vec::new(),
            counts: Counts {
                tasks: after.tasks - before.tasks,
                tool_calls: after.tool_calls - before.tool_calls,
                failed_tool_calls: after.failed_tool_calls - before.failed_tool_calls,
                retry_loops: after.retry_loops - before.retry_loops,
                potentially_risky_actions: after.potentially_risky_actions
                    - before.potentially_risky_actions,
                potential_pii_outputs: after.potential_pii_outputs - before.potential_pii_outputs,
                frustration: crate::frustration::FrustrationSignals {
                    correction_turns: after.frustration.correction_turns
                        - before.frustration.correction_turns,
                    repeated_prompts: after.frustration.repeated_prompts
                        - before.frustration.repeated_prompts,
                    rapid_aborts: after.frustration.rapid_aborts - before.frustration.rapid_aborts,
                    tool_failure_streaks: after.frustration.tool_failure_streaks
                        - before.frustration.tool_failure_streaks,
                },
                ..Counts::default()
            },
        }
    }
}

/// A batch contains replacement session summaries, never source paths or text.
/// A receiver must replace each session's previous revision, not add both revisions.
#[derive(PartialEq, Eq, Serialize)]
pub struct Batch {
    pub schema_version: u32,
    pub after_revision: i64,
    pub through_revision: i64,
    pub sessions: Vec<SessionSummary>,
}

#[derive(PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    pub session_key: String,
    pub revision: i64,
    pub source: u32,
    pub events: Vec<Event>,
}

pub struct History {
    pub(crate) connection: Connection,
    // Serialize ingestion/export with other CLI processes, including initial schema setup.
    _lock: std::fs::File,
}

#[cfg(unix)]
pub(crate) fn open_readonly(home: &Path, limit: i32) -> Result<Option<Connection>, String> {
    use rusqlite::OpenFlags;
    use std::os::unix::fs::MetadataExt;
    if !home.is_absolute() {
        return Err(DATABASE_ERROR.into());
    }
    let home = home.canonicalize().map_err(|_| DATABASE_ERROR)?;
    let directory = home.join(".gentrail");
    let path = directory.join("history.db");
    let owner = home.metadata().map_err(|_| DATABASE_ERROR)?.uid();
    for entry in [&directory, &path] {
        let metadata = match entry.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(_) => return Err(DATABASE_ERROR.into()),
        };
        if metadata.uid() != owner
            || metadata.mode() & 0o077 != 0
            || (if entry == &directory {
                !metadata.is_dir()
            } else {
                !metadata.is_file() || metadata.nlink() != 1
            })
        {
            return Err(DATABASE_ERROR.into());
        }
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| DATABASE_ERROR)?;
    db.busy_timeout(std::time::Duration::from_millis(20))
        .map_err(|_| DATABASE_ERROR)?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF")
        .map_err(|_| DATABASE_ERROR)?;
    db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, limit)
        .map_err(|_| DATABASE_ERROR)?;
    let application: u32 = db
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|_| DATABASE_ERROR)?;
    if application != 0x47545248 {
        return Err(DATABASE_ERROR.into());
    }
    Ok(Some(db))
}

impl History {
    #[cfg(unix)]
    pub fn open(home: &Path) -> Result<Self, String> {
        use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
        use cap_std::fs::{DirBuilder, DirBuilderExt, OpenOptions, OpenOptionsExt};
        use cap_std::fs::{MetadataExt as _, PermissionsExt as _};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let home = home
            .canonicalize()
            .map_err(|_| "cannot open history home")?;
        let database_path = home.join(".gentrail/history.db");
        let home = crate::scan::open_home(&home).map_err(|_| "cannot open history home")?;
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        match home.create_dir_with(".gentrail", &builder) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("cannot create private history directory".into()),
        }
        let directory = home
            .open_dir_nofollow(".gentrail")
            .map_err(|_| "history directory must not be a symlink")?;
        let metadata = directory.dir_metadata().map_err(|_| DATABASE_ERROR)?;
        let owner = home.dir_metadata().map_err(|_| DATABASE_ERROR)?.uid();
        if metadata.uid() != owner || metadata.permissions().mode() & 0o077 != 0 {
            return Err("history directory must be private (0700)".into());
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .follow(FollowSymlinks::No)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
        let lock = directory
            .open_with("history.lock", &options)
            .map_err(|_| "cannot open private history lock")?
            .into_std();
        let lock_metadata = lock.metadata().map_err(|_| DATABASE_ERROR)?;
        if !lock_metadata.is_file() || lock_metadata.nlink() != 1 || lock_metadata.uid() != owner {
            return Err("history lock must be a regular file with one link".into());
        }
        // Another process can briefly inherit a closing file description before exec.
        // Lock a dedicated lockfile rather than history.db so BSD flock does not
        // conflict with SQLite's own file locks on macOS.
        for attempt in 0..=5 {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if attempt < 5 => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err("local history is busy. Try again".into());
                }
                Err(std::fs::TryLockError::Error(_)) => return Err(DATABASE_ERROR.into()),
            }
        }
        lock.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| DATABASE_ERROR)?;
        let database_file = directory
            .open_with("history.db", &options)
            .map_err(|_| "cannot open private history database")?
            .into_std();
        let metadata = database_file.metadata().map_err(|_| DATABASE_ERROR)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != owner {
            return Err("history database must be a regular file with one link".into());
        }
        database_file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| DATABASE_ERROR)?;
        drop(database_file);
        // All components were checked without symlinks. SQLite also refuses leaf links.
        let connection = Connection::open_with_flags(
            database_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| DATABASE_ERROR)?;
        let mut history = Self {
            connection,
            _lock: lock,
        };
        history.initialize().map_err(|_| DATABASE_ERROR)?;
        Ok(history)
    }

    #[cfg(not(unix))]
    pub fn open(_home: &Path) -> Result<Self, String> {
        Err("private local history is unsupported on this platform".into())
    }

    fn initialize(&mut self) -> rusqlite::Result<()> {
        let application: u32 = self
            .connection
            .query_row("PRAGMA application_id", [], |row| row.get(0))?;
        let tables: u32 =
            self.connection
                .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if application != 0x47545248 && (application != 0 || tables != 0) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        self.connection
            .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1 << 20)?;
        self.connection.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON;")?;
        let version: u32 = self
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let transaction = self.connection.transaction()?;
        transaction.execute_batch("
            CREATE TABLE IF NOT EXISTS local_presidio (
                id INTEGER PRIMARY KEY CHECK(id=1), origin TEXT NOT NULL,
                scans INTEGER NOT NULL, text_checks INTEGER NOT NULL, hooks INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revisions (revision INTEGER PRIMARY KEY AUTOINCREMENT);
            CREATE TABLE IF NOT EXISTS sessions (
                session_key TEXT PRIMARY KEY, source INTEGER NOT NULL CHECK(source BETWEEN 0 AND 4),
                fingerprint TEXT NOT NULL, exportable INTEGER NOT NULL CHECK(exportable IN (0,1)), revision INTEGER NOT NULL, summary TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tool_events (
                session_key TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
                event_index INTEGER NOT NULL, timestamp TEXT NOT NULL,
                tasks INTEGER NOT NULL, calls INTEGER NOT NULL, failed INTEGER NOT NULL, retries INTEGER NOT NULL, diagnostics TEXT,
                correction_turns INTEGER NOT NULL, repeated_prompts INTEGER NOT NULL, rapid_aborts INTEGER NOT NULL, tool_failure_streaks INTEGER NOT NULL,
                PRIMARY KEY(session_key, event_index)
            );
            CREATE TABLE IF NOT EXISTS findings (
                session_key TEXT NOT NULL, event_index INTEGER NOT NULL,
                kind INTEGER NOT NULL CHECK(kind IN (0,1)), count INTEGER NOT NULL CHECK(count > 0),
                PRIMARY KEY(session_key,event_index,kind),
                FOREIGN KEY(session_key,event_index) REFERENCES tool_events ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS sync_cursors (target_key TEXT PRIMARY KEY, revision INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS session_enrichments (
                session_key TEXT PRIMARY KEY REFERENCES sessions ON DELETE CASCADE,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_revision ON sessions(revision);
            CREATE INDEX IF NOT EXISTS events_timestamp ON tool_events(session_key,timestamp);
        ")?;
        // Don't advance SQLite's change counter merely by opening a current database.
        if application == 0 || version == 0 {
            transaction
                .execute_batch("PRAGMA application_id=1196708424; PRAGMA user_version=1;")?;
        }
        transaction.commit()
    }

    pub(crate) fn session_key(path: &Path, scope: &Scope) -> String {
        let mut hash = Sha256::new();
        hash.update(path.as_os_str().as_encoded_bytes());
        hash.update([0]);
        hash.update(scope.name());
        if let Scope::Dir(path) | Scope::Repo(path) = scope {
            hash.update([0]);
            hash.update(path.as_os_str().as_encoded_bytes());
        }
        format!("{:x}", hash.finalize())
    }

    pub(crate) fn save_enrichments(&self, key: &str, counts: &Counts) -> Result<(), String> {
        #[derive(Serialize)]
        struct Enrichments<'a> {
            tool_stats: &'a std::collections::BTreeMap<String, crate::report::ToolStats>,
            failure_categories: &'a std::collections::BTreeMap<String, u64>,
            internal_advisor_messages: u64,
            turns_with_errors: u64,
            turns_with_three_plus_errors: u64,
            turns_with_fifty_plus_calls: u64,
            repeated_tool_approaches: u64,
        }
        let payload = serde_json::to_string(&Enrichments {
            tool_stats: &counts.tool_stats,
            failure_categories: &counts.failure_categories,
            internal_advisor_messages: counts.internal_advisor_messages,
            turns_with_errors: counts.turns_with_errors,
            turns_with_three_plus_errors: counts.turns_with_three_plus_errors,
            turns_with_fifty_plus_calls: counts.turns_with_fifty_plus_calls,
            repeated_tool_approaches: counts.repeated_tool_approaches,
        })
        .map_err(|_| DATABASE_ERROR)?;
        self.connection
            .execute(
                "INSERT OR REPLACE INTO session_enrichments(session_key, payload) VALUES(?, ?)",
                params![key, payload],
            )
            .map_err(|_| DATABASE_ERROR)?;
        Ok(())
    }

    pub(crate) fn load_enrichments(&self, key: &str) -> Option<Counts> {
        #[derive(serde::Deserialize)]
        struct Enrichments {
            #[serde(default)]
            tool_stats: std::collections::BTreeMap<String, crate::report::ToolStats>,
            #[serde(default)]
            failure_categories: std::collections::BTreeMap<String, u64>,
            #[serde(default)]
            internal_advisor_messages: u64,
            #[serde(default)]
            turns_with_errors: u64,
            #[serde(default)]
            turns_with_three_plus_errors: u64,
            #[serde(default)]
            turns_with_fifty_plus_calls: u64,
            #[serde(default)]
            repeated_tool_approaches: u64,
        }
        let payload: String = self
            .connection
            .query_row(
                "SELECT payload FROM session_enrichments WHERE session_key = ?",
                [key],
                |row| row.get(0),
            )
            .ok()?;
        let parsed: Enrichments = serde_json::from_str(&payload).ok()?;
        Some(Counts {
            tool_stats: parsed.tool_stats,
            failure_categories: parsed.failure_categories,
            internal_advisor_messages: parsed.internal_advisor_messages,
            turns_with_errors: parsed.turns_with_errors,
            turns_with_three_plus_errors: parsed.turns_with_three_plus_errors,
            turns_with_fifty_plus_calls: parsed.turns_with_fifty_plus_calls,
            repeated_tool_approaches: parsed.repeated_tool_approaches,
            ..Counts::default()
        })
    }

    pub(crate) fn load(
        &self,
        key: &str,
        fingerprint: &str,
        window_fingerprint: Option<&str>,
        report: &Report,
    ) -> Result<Option<(Coverage, Vec<Event>)>, String> {
        let summary: Option<String> = self
            .connection
            .query_row(
                "SELECT summary FROM sessions WHERE session_key=? AND fingerprint IN (?,?)",
                params![key, fingerprint, window_fingerprint],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| DATABASE_ERROR)?;
        let Some(summary) = summary else {
            return Ok(None);
        };
        let coverage: Coverage = serde_json::from_str(&summary).map_err(|_| DATABASE_ERROR)?;
        let events = self.events(
            key,
            Some((report.window_start, report.window_end_exclusive)),
        )?;
        Ok(Some((coverage, events)))
    }

    pub(crate) fn has_events(&self, key: &str) -> Result<bool, String> {
        self.connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tool_events WHERE session_key=?)",
                [key],
                |row| row.get(0),
            )
            .map_err(|_| DATABASE_ERROR.into())
    }

    // The scan owns this connection. Dropping it on error rolls back the batch.
    pub(crate) fn begin_scan(&self) -> Result<(), String> {
        self.connection
            .execute_batch("BEGIN")
            .map_err(|_| DATABASE_ERROR.into())
    }

    pub(crate) fn commit_scan(&self) -> Result<(), String> {
        self.connection
            .execute_batch("COMMIT")
            .map_err(|_| DATABASE_ERROR.into())
    }

    pub(crate) fn replace(
        &mut self,
        key: &str,
        fingerprint: &str,
        source: Source,
        coverage: &Coverage,
        exportable: bool,
        events: &[Event],
    ) -> Result<(), String> {
        let summary = serde_json::to_string(coverage).map_err(|_| DATABASE_ERROR)?;
        let transaction = self.connection.savepoint().map_err(|_| DATABASE_ERROR)?;
        let write = || -> rusqlite::Result<()> {
            transaction.execute("INSERT INTO revisions DEFAULT VALUES", [])?;
            let revision = transaction.last_insert_rowid();
            transaction.execute("DELETE FROM revisions WHERE revision < ?", [revision])?;
            transaction.execute("DELETE FROM sessions WHERE session_key=?", [key])?;
            transaction.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
                params![
                    key,
                    source as u32,
                    fingerprint,
                    exportable,
                    revision,
                    summary
                ],
            )?;
            let mut insert =
                transaction.prepare("INSERT INTO tool_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")?;
            let mut finding = transaction.prepare("INSERT INTO findings VALUES(?,?,?,?)")?;
            for (index, event) in events.iter().enumerate() {
                let counts = &event.counts;
                insert.execute(params![
                    key,
                    index as i64,
                    event
                        .timestamp
                        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                    sql_count(counts.tasks)?,
                    sql_count(counts.tool_calls)?,
                    sql_count(counts.failed_tool_calls)?,
                    sql_count(counts.retry_loops)?,
                    (event.diagnostics != crate::fix::Diagnostics::default()
                        || !event.patterns.is_empty())
                    .then(|| serde_json::to_string(&LocalMetadata {
                        diagnostics: event.diagnostics.clone(),
                        patterns: event.patterns.clone(),
                    }))
                    .transpose()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    sql_count(counts.frustration.correction_turns)?,
                    sql_count(counts.frustration.repeated_prompts)?,
                    sql_count(counts.frustration.rapid_aborts)?,
                    sql_count(counts.frustration.tool_failure_streaks)?,
                ])?;
                for (kind, count) in [
                    (0, counts.potentially_risky_actions),
                    (1, counts.potential_pii_outputs),
                ] {
                    if count > 0 {
                        finding.execute(params![key, index as i64, kind, sql_count(count)?])?;
                    }
                }
            }
            Ok(())
        };
        write().map_err(|_| DATABASE_ERROR)?;
        transaction.commit().map_err(|_| DATABASE_ERROR.into())
    }

    fn events(
        &self,
        key: &str,
        window: Option<(DateTime<Utc>, DateTime<Utc>)>,
    ) -> Result<Vec<Event>, String> {
        let mut query = self.connection.prepare("SELECT timestamp,tasks,calls,failed,retries,correction_turns,repeated_prompts,rapid_aborts,tool_failure_streaks,
            COALESCE((SELECT count FROM findings f WHERE f.session_key=e.session_key AND f.event_index=e.event_index AND kind=0),0),
            COALESCE((SELECT count FROM findings f WHERE f.session_key=e.session_key AND f.event_index=e.event_index AND kind=1),0),diagnostics
            FROM tool_events e WHERE session_key=? AND (? IS NULL OR timestamp>=?) AND (? IS NULL OR timestamp<?) ORDER BY event_index LIMIT ?")
            .map_err(|_| DATABASE_ERROR)?;
        let start = window.map(|w| w.0.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
        let end = window.map(|w| w.1.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
        let rows = query
            .query_map(
                params![key, start, start, end, end, EVENTS_MAX as i64 + 1],
                |row| {
                    let timestamp: String = row.get(0)?;
                    Ok((
                        timestamp,
                        Counts {
                            tasks: read_count(row, 1)?,
                            tool_calls: read_count(row, 2)?,
                            failed_tool_calls: read_count(row, 3)?,
                            retry_loops: read_count(row, 4)?,
                            frustration: crate::frustration::FrustrationSignals {
                                correction_turns: read_count(row, 5)?,
                                repeated_prompts: read_count(row, 6)?,
                                rapid_aborts: read_count(row, 7)?,
                                tool_failure_streaks: read_count(row, 8)?,
                            },
                            potentially_risky_actions: read_count(row, 9)?,
                            potential_pii_outputs: read_count(row, 10)?,
                            ..Counts::default()
                        },
                        row.get::<_, Option<String>>(11)?,
                    ))
                },
            )
            .map_err(|_| DATABASE_ERROR)?;
        let mut events = Vec::new();
        for row in rows {
            let (timestamp, counts, diagnostics) = row.map_err(|_| DATABASE_ERROR)?;
            if events.len() == EVENTS_MAX {
                return Err("local history event limit exceeded".into());
            }
            let metadata: LocalMetadata = diagnostics
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| DATABASE_ERROR)?
                .unwrap_or_default();
            events.push(Event {
                timestamp: timestamp.parse().map_err(|_| DATABASE_ERROR)?,
                counts,
                diagnostics: metadata.diagnostics,
                patterns: metadata.patterns,
            });
        }
        Ok(events)
    }

    /// Reads at most 100 changed sessions. Export is local and does not advance a cursor.
    /// Call acknowledge only after the exact batch has been durably accepted.
    pub fn pending(&self, target: &str) -> Result<Batch, String> {
        let target = target_key(target)?;
        let after: i64 = self
            .connection
            .query_row(
                "SELECT revision FROM sync_cursors WHERE target_key=?",
                [&target],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| DATABASE_ERROR)?
            .unwrap_or(0);
        let mut query = self.connection.prepare("SELECT session_key,revision,source FROM sessions WHERE exportable=1 AND revision>? ORDER BY revision LIMIT 100").map_err(|_| DATABASE_ERROR)?;
        let rows = query
            .query_map([after], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, u32>(2)?,
                ))
            })
            .map_err(|_| DATABASE_ERROR)?;
        let mut batch = Batch {
            schema_version: 1,
            after_revision: after,
            through_revision: after,
            sessions: Vec::new(),
        };
        let mut event_count = 0;
        for row in rows {
            let (session_key, revision, source) = row.map_err(|_| DATABASE_ERROR)?;
            let events = self.events(&session_key, None)?;
            if event_count + events.len() > EVENTS_MAX && !batch.sessions.is_empty() {
                break;
            }
            event_count += events.len();
            batch.through_revision = revision;
            batch.sessions.push(SessionSummary {
                session_key,
                revision,
                source,
                events,
            });
        }
        Ok(batch)
    }

    pub fn acknowledge(&mut self, target: &str, batch: &Batch) -> Result<(), String> {
        let expected = self.pending(target)?;
        if expected != *batch {
            return Err("history batch changed. Export again before acknowledging".into());
        }
        self.connection.execute("INSERT INTO sync_cursors VALUES(?,?) ON CONFLICT(target_key) DO UPDATE SET revision=excluded.revision",
            params![target_key(target)?, batch.through_revision]).map_err(|_| DATABASE_ERROR)?;
        Ok(())
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct LocalMetadata {
    #[serde(flatten)]
    diagnostics: crate::fix::Diagnostics,
    #[serde(default)]
    patterns: Vec<crate::analysis::Pattern>,
}

fn target_key(target: &str) -> Result<String, String> {
    if target.is_empty() || target.len() > 4096 {
        return Err("invalid local sync target".into());
    }
    Ok(format!("{:x}", Sha256::digest(target.as_bytes())))
}

pub(crate) fn merge_coverage(target: &mut Coverage, value: &Coverage) {
    target.files += value.files;
    target.missing_roots += value.missing_roots;
    target.unreadable_entries += value.unreadable_entries;
    target.unsupported_files += value.unsupported_files;
    target.outside_scope_files += value.outside_scope_files;
    target.unattributed_records += value.unattributed_records;
    target.invalid_records += value.invalid_records;
    target.unsupported_records += value.unsupported_records;
    target.undated_records += value.undated_records;
    target.unmatched_tool_results += value.unmatched_tool_results;
    target.unknown_tool_outcomes += value.unknown_tool_outcomes;
    target.unresolved_tool_calls += value.unresolved_tool_calls;
    if let Some(bounds) = &value.bounded {
        let target = target.bound();
        target.oversized_records += bounds.oversized_records;
        target.skipped_files += bounds.skipped_files;
        target.traversal_limited |= bounds.traversal_limited;
    }
}

fn read_count(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let count: i64 = row.get(index)?;
    u64::try_from(count).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, count))
}

fn sql_count(count: u64) -> rusqlite::Result<i64> {
    i64::try_from(count).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

pub(crate) fn apply(report: &mut Report, source: Source, coverage: &Coverage, events: &[Event]) {
    merge_coverage(&mut report.coverage, coverage);
    let counts = match source {
        Source::Claude => &mut report.claude,
        Source::Codex => &mut report.codex,
        Source::Pi => &mut report.pi,
        Source::Omp => &mut report.omp,
        Source::Agy => &mut report.agy,
    };
    for event in events {
        if event.timestamp >= report.window_start && event.timestamp < report.window_end_exclusive {
            counts.merge(&event.counts);
            if event.diagnostics.replay.iter().any(|row| row.matches > 0) {
                let day = report
                    .diagnostics
                    .replay_days
                    .entry(event.timestamp.date_naive())
                    .or_default();
                for (total, sample) in day.iter_mut().zip(event.diagnostics.replay) {
                    total.merge(sample);
                }
                debug_assert!(report.diagnostics.replay_days.len() <= 31);
            }
            report.diagnostics.merge(event.diagnostics.clone());
        }
    }
}
