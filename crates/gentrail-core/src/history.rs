//! Local-only history without prompts, arguments or outputs. The only names it
//! keeps for a session are its project folder, tools, models, test and build
//! commands, missing programs, types of subagents and the base names of files read
//! or edited.
#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
use crate::report::{Counts, Coverage, Projects, Report, Source};
use crate::scope::Scope;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

pub(crate) const EVENTS_MAX: usize = 200_000;
pub(crate) const TAIL_CURSOR_SCHEMA_VERSION: u32 = 1;
const TAIL_CURSOR_BYTES_MAX: usize = (1 << 20) - 4096;
const DATABASE_ERROR: &str = "cannot read or update local history";

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct CoreCounts {
    pub tasks: u64,
    pub tool_calls: u64,
    pub failed_tool_calls: u64,
    pub retry_loops: u64,
    pub potentially_risky_actions: u64,
    pub potential_pii_outputs: u64,
    pub frustration: crate::frustration::FrustrationSignals,
}

impl CoreCounts {
    pub(crate) fn from_counts(counts: &Counts) -> Self {
        Self {
            tasks: counts.tasks,
            tool_calls: counts.tool_calls,
            failed_tool_calls: counts.failed_tool_calls,
            retry_loops: counts.retry_loops,
            potentially_risky_actions: counts.potentially_risky_actions,
            potential_pii_outputs: counts.potential_pii_outputs,
            frustration: counts.frustration,
        }
    }

    pub(crate) fn apply_to(&self, counts: &mut Counts) {
        counts.tasks = self.tasks;
        counts.tool_calls = self.tool_calls;
        counts.failed_tool_calls = self.failed_tool_calls;
        counts.retry_loops = self.retry_loops;
        counts.potentially_risky_actions = self.potentially_risky_actions;
        counts.potential_pii_outputs = self.potential_pii_outputs;
        counts.frustration = self.frustration;
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) enum TailKind {
    JsonLines {
        dev: u64,
        ino: u64,
        offset: u64,
        head_len: u32,
        head_hash: [u8; 32],
        tail_len: u32,
        tail_hash: [u8; 32],
    },
    SqliteAgy {
        dev: u64,
        ino: u64,
        last_idx: i64,
        prefix_count: i64,
        prefix_payload_bytes: i64,
        last_row_hash: [u8; 32],
    },
}

/// Content-free incremental resume checkpoint for an active transcript.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct TailCursor {
    pub schema_version: u32,
    pub analysis_version: String,
    pub kind: TailKind,
    pub attribution_selected: bool,
    pub core_counts: CoreCounts,
    pub pre_finish_coverage: Coverage,
    pub state: crate::records::RecordState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub timestamp: DateTime<Utc>,
    pub counts: Counts,
    #[serde(skip)]
    pub(crate) diagnostics: crate::agent::Diagnostics,
    #[serde(skip)]
    pub(crate) patterns: Vec<crate::analysis::Pattern>,
    #[serde(skip)]
    pub(crate) subjects: Vec<crate::about::Subject>,
}

impl Event {
    pub(crate) fn delta(timestamp: DateTime<Utc>, before: &Counts, after: &Counts) -> Self {
        Self {
            timestamp,
            diagnostics: Default::default(),
            patterns: Vec::new(),
            subjects: Vec::new(),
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
    pub connection: Connection,
    // Serialize ingestion/export with other CLI processes, including initial schema setup.
    // Declared last so `connection` drops before `FileLock::drop` unlocks the lockfile.
    _lock: crate::hook_files::FileLock,
}

#[cfg(unix)]
pub fn open_readonly(home: &Path, limit: i32) -> Result<Option<Connection>, String> {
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
    pub fn open(home: &Path) -> Result<Self, String> {
        use cap_fs_ext::DirExt;
        #[cfg(unix)]
        use cap_std::fs::{MetadataExt as _, PermissionsExt as _};
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        let home = crate::hook_files::canonicalize(home).map_err(|_| "cannot open history home")?;
        let database_path = home.join(".gentrail").join("history.db");
        let home = crate::scan::open_home(&home).map_err(|_| "cannot open history home")?;
        let builder = crate::hook_files::private_directory_builder();
        match home.create_dir_with(".gentrail", &builder) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("cannot create private history directory".into()),
        }
        let directory = home
            .open_dir_nofollow(".gentrail")
            .map_err(|_| "history directory must not be a symlink")?;
        #[cfg(unix)]
        let owner = {
            let metadata = directory.dir_metadata().map_err(|_| DATABASE_ERROR)?;
            let owner = home.dir_metadata().map_err(|_| DATABASE_ERROR)?.uid();
            if metadata.uid() != owner || metadata.permissions().mode() & 0o077 != 0 {
                return Err("history directory must be private (0700)".into());
            }
            owner
        };
        let mut options = crate::hook_files::private_options();
        options.read(true).write(true).create(true);
        let lock_file = directory
            .open_with("history.lock", &options)
            .map_err(|_| "cannot open private history lock")?;
        let lock_metadata = lock_file.metadata().map_err(|_| DATABASE_ERROR)?;
        if !lock_metadata.is_file() || cap_fs_ext::MetadataExt::nlink(&lock_metadata) != 1 {
            return Err("history lock must be a regular file with one link".into());
        }
        #[cfg(unix)]
        if lock_metadata.uid() != owner {
            return Err("history lock must be a regular file with one link".into());
        }
        let lock = lock_file.into_std();
        // Another process can briefly inherit a closing file description before exec.
        // Lock a dedicated lockfile rather than history.db so BSD flock does not
        // conflict with SQLite's own file locks on macOS.
        for attempt in 0..=25 {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if attempt < 25 => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err("local history is busy. Try again".into());
                }
                Err(std::fs::TryLockError::Error(_)) => return Err(DATABASE_ERROR.into()),
            }
        }
        #[cfg(unix)]
        lock.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| DATABASE_ERROR)?;
        let database_file = directory
            .open_with("history.db", &options)
            .map_err(|_| "cannot open private history database")?;
        let metadata = database_file.metadata().map_err(|_| DATABASE_ERROR)?;
        if !metadata.is_file() || cap_fs_ext::MetadataExt::nlink(&metadata) != 1 {
            return Err("history database must be a regular file with one link".into());
        }
        #[cfg(unix)]
        if metadata.uid() != owner {
            return Err("history database must be a regular file with one link".into());
        }
        let database_file = database_file.into_std();
        #[cfg(unix)]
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
            _lock: crate::hook_files::FileLock(lock),
        };
        history.initialize().map_err(|_| DATABASE_ERROR)?;
        Ok(history)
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
            CREATE TABLE IF NOT EXISTS tail_cursors (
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

    pub(crate) fn save_enrichments(
        &self,
        key: &str,
        counts: &Counts,
        projects: &Projects,
    ) -> Result<(), String> {
        #[derive(Serialize)]
        struct Enrichments<'a> {
            tool_stats: &'a std::collections::BTreeMap<String, crate::report::ToolStats>,
            failure_categories: &'a std::collections::BTreeMap<String, u64>,
            internal_advisor_messages: u64,
            turns_with_errors: u64,
            turns_with_three_plus_errors: u64,
            turns_with_fifty_plus_calls: u64,
            repeated_tool_approaches: u64,
            projects: &'a Projects,
        }
        let payload = serde_json::to_string(&Enrichments {
            tool_stats: &counts.tool_stats,
            failure_categories: &counts.failure_categories,
            internal_advisor_messages: counts.internal_advisor_messages,
            turns_with_errors: counts.turns_with_errors,
            turns_with_three_plus_errors: counts.turns_with_three_plus_errors,
            turns_with_fifty_plus_calls: counts.turns_with_fifty_plus_calls,
            repeated_tool_approaches: counts.repeated_tool_approaches,
            projects,
        })
        .map_err(|_| DATABASE_ERROR)?;
        let mut stmt = self
            .connection
            .prepare_cached(
                "INSERT OR REPLACE INTO session_enrichments(session_key, payload) VALUES(?, ?)",
            )
            .map_err(|_| DATABASE_ERROR)?;
        stmt.execute(params![key, payload])
            .map_err(|_| DATABASE_ERROR)?;
        Ok(())
    }

    pub(crate) fn load_enrichments(&self, key: &str) -> Option<Enrichments> {
        let mut stmt = self
            .connection
            .prepare_cached("SELECT payload FROM session_enrichments WHERE session_key = ?")
            .ok()?;
        let payload: String = stmt.query_row([key], |row| row.get(0)).ok()?;
        parse_enrichments(&payload)
    }

    pub(crate) fn load_tail_cursor(
        &self,
        key: &str,
        expected_analysis_version: &str,
    ) -> Option<TailCursor> {
        let mut stmt = self
            .connection
            .prepare_cached("SELECT payload FROM tail_cursors WHERE session_key = ?")
            .ok()?;
        let payload: String = stmt.query_row([key], |row| row.get(0)).ok()?;
        let cursor: TailCursor = serde_json::from_str(&payload).ok()?;
        (cursor.schema_version == TAIL_CURSOR_SCHEMA_VERSION
            && cursor.analysis_version == expected_analysis_version)
            .then_some(cursor)
    }

    pub(crate) fn save_tail_cursor(&self, key: &str, cursor: &TailCursor) -> Result<(), String> {
        let Ok(payload) = serde_json::to_string(cursor) else {
            return Ok(());
        };
        if payload.len() > TAIL_CURSOR_BYTES_MAX {
            let _ = self
                .connection
                .execute("DELETE FROM tail_cursors WHERE session_key = ?", [key]);
            return Ok(());
        }
        let mut stmt = self
            .connection
            .prepare_cached(
                "INSERT OR REPLACE INTO tail_cursors(session_key, payload) VALUES(?, ?)",
            )
            .map_err(|_| DATABASE_ERROR)?;
        stmt.execute(params![key, payload])
            .map_err(|_| DATABASE_ERROR)?;
        Ok(())
    }

    pub(crate) fn clear_tail_cursor(&self, key: &str) -> Result<(), String> {
        let mut stmt = self
            .connection
            .prepare_cached("DELETE FROM tail_cursors WHERE session_key = ?")
            .map_err(|_| DATABASE_ERROR)?;
        stmt.execute([key]).map_err(|_| DATABASE_ERROR)?;
        Ok(())
    }

    /// Aggregates a cached session in SQL directly into `report`, avoiding
    /// per-event allocation when recommendations (`Observations`) are not needed.
    /// Returns the totals that aren't events, or nothing when the cache has no
    /// entry for this file.
    pub(crate) fn apply_cached_summary(
        &self,
        key: &str,
        fingerprint: &str,
        window_fingerprint: Option<&str>,
        source: Source,
        report: &mut Report,
    ) -> Result<Option<Enrichments>, String> {
        let mut stmt = self
            .connection
            .prepare_cached(
                "SELECT s.summary, e.payload FROM sessions s \
                 JOIN session_enrichments e ON e.session_key = s.session_key \
                 WHERE s.session_key=? AND s.fingerprint IN (?,?)",
            )
            .map_err(|_| DATABASE_ERROR)?;
        let row: Option<(String, String)> = stmt
            .query_row(params![key, fingerprint, window_fingerprint], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(|_| DATABASE_ERROR)?;
        let Some((summary, enrichments_json)) = row else {
            return Ok(None);
        };
        let Some(enriched) = parse_enrichments(&enrichments_json) else {
            return Ok(None);
        };
        let coverage: Coverage = serde_json::from_str(&summary).map_err(|_| DATABASE_ERROR)?;
        let start = report
            .window_start
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let end = report
            .window_end_exclusive
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let mut agg = self
            .connection
            .prepare_cached(
                "SELECT COUNT(*), COALESCE(SUM(tasks),0), COALESCE(SUM(calls),0), \
                 COALESCE(SUM(failed),0), COALESCE(SUM(retries),0), \
                 COALESCE(SUM(correction_turns),0), COALESCE(SUM(repeated_prompts),0), \
                 COALESCE(SUM(rapid_aborts),0), COALESCE(SUM(tool_failure_streaks),0) \
                 FROM tool_events WHERE session_key=? AND timestamp>=? AND timestamp<?",
            )
            .map_err(|_| DATABASE_ERROR)?;
        let (event_count, mut counts) = agg
            .query_row(params![key, &start, &end], |row| {
                let event_count = read_count(row, 0)?;
                Ok((
                    event_count,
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
                        ..Counts::default()
                    },
                ))
            })
            .map_err(|_| DATABASE_ERROR)?;
        if event_count > EVENTS_MAX as u64 {
            return Err("local history event limit exceeded".into());
        }
        if event_count > 0 {
            let mut findings_stmt = self
                .connection
                .prepare_cached(
                    "SELECT f.kind, COALESCE(SUM(f.count),0) FROM findings f \
                     JOIN tool_events e ON e.session_key=f.session_key AND e.event_index=f.event_index \
                     WHERE e.session_key=? AND e.timestamp>=? AND e.timestamp<? GROUP BY f.kind",
                )
                .map_err(|_| DATABASE_ERROR)?;
            let finding_rows = findings_stmt
                .query_map(params![key, &start, &end], |row| {
                    Ok((row.get::<_, i64>(0)?, read_count(row, 1)?))
                })
                .map_err(|_| DATABASE_ERROR)?;
            for row in finding_rows {
                let (kind, count) = row.map_err(|_| DATABASE_ERROR)?;
                match kind {
                    0 => counts.potentially_risky_actions += count,
                    1 => counts.potential_pii_outputs += count,
                    _ => {}
                }
            }
            let mut diag_stmt = self
                .connection
                .prepare_cached(
                    "SELECT timestamp, diagnostics FROM tool_events \
                     WHERE session_key=? AND timestamp>=? AND timestamp<? AND diagnostics IS NOT NULL \
                     ORDER BY event_index",
                )
                .map_err(|_| DATABASE_ERROR)?;
            let diag_rows = diag_stmt
                .query_map(params![key, &start, &end], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|_| DATABASE_ERROR)?;
            for row in diag_rows {
                let (timestamp, diagnostics) = row.map_err(|_| DATABASE_ERROR)?;
                let timestamp: DateTime<Utc> = timestamp.parse().map_err(|_| DATABASE_ERROR)?;
                let metadata: LocalMetadata =
                    serde_json::from_str(&diagnostics).map_err(|_| DATABASE_ERROR)?;
                merge_event_diagnostics(report, timestamp, metadata.diagnostics);
            }
        }
        merge_coverage(&mut report.coverage, &coverage);
        let target_counts = source_counts_mut(report, source);
        target_counts.merge(&counts);
        Ok(Some(enriched))
    }

    pub(crate) fn load_with_enrichments(
        &self,
        key: &str,
        fingerprint: &str,
        window_fingerprint: Option<&str>,
        report: &Report,
    ) -> Result<Option<(Coverage, Vec<Event>, Enrichments)>, String> {
        let mut stmt = self
            .connection
            .prepare_cached(
                "SELECT s.summary, e.payload FROM sessions s \
                 JOIN session_enrichments e ON e.session_key = s.session_key \
                 WHERE s.session_key=? AND s.fingerprint IN (?,?)",
            )
            .map_err(|_| DATABASE_ERROR)?;
        let row: Option<(String, String)> = stmt
            .query_row(params![key, fingerprint, window_fingerprint], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(|_| DATABASE_ERROR)?;
        let Some((summary, enrichments_json)) = row else {
            return Ok(None);
        };
        let Some(enriched) = parse_enrichments(&enrichments_json) else {
            return Ok(None);
        };
        let coverage: Coverage = serde_json::from_str(&summary).map_err(|_| DATABASE_ERROR)?;
        let events = self.events(
            key,
            Some((report.window_start, report.window_end_exclusive)),
        )?;
        Ok(Some((coverage, events, enriched)))
    }

    pub(crate) fn all_events(&self, key: &str) -> Result<Vec<Event>, String> {
        self.events(key, None)
    }

    pub(crate) fn has_events(&self, key: &str) -> Result<bool, String> {
        let mut stmt = self
            .connection
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM tool_events WHERE session_key=?)")
            .map_err(|_| DATABASE_ERROR)?;
        stmt.query_row([key], |row| row.get(0))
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
            let mut insert = transaction
                .prepare_cached("INSERT INTO tool_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")?;
            let mut finding = transaction.prepare_cached("INSERT INTO findings VALUES(?,?,?,?)")?;
            for (index, event) in events.iter().enumerate() {
                insert_event(&mut insert, &mut finding, key, index, event)?;
            }
            Ok(())
        };
        write().map_err(|_| DATABASE_ERROR)?;
        transaction.commit().map_err(|_| DATABASE_ERROR.into())
    }

    /// Incrementally updates a session in place, touching only mutated earlier
    /// events and newly appended tail events while advancing the sync revision.
    pub(crate) fn append_tail(
        &mut self,
        key: &str,
        fingerprint: &str,
        coverage: &Coverage,
        events: &[Event],
        base_len: usize,
        modified_indices: &[usize],
    ) -> Result<(), String> {
        let summary = serde_json::to_string(coverage).map_err(|_| DATABASE_ERROR)?;
        let transaction = self.connection.savepoint().map_err(|_| DATABASE_ERROR)?;
        let write = || -> rusqlite::Result<()> {
            transaction.execute("INSERT INTO revisions DEFAULT VALUES", [])?;
            let revision = transaction.last_insert_rowid();
            transaction.execute("DELETE FROM revisions WHERE revision < ?", [revision])?;
            let updated = transaction.execute(
                "UPDATE sessions SET fingerprint=?, revision=?, summary=? WHERE session_key=?",
                params![fingerprint, revision, summary, key],
            )?;
            if updated != 1 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if !modified_indices.is_empty() {
                let mut seen = std::collections::BTreeSet::new();
                let mut delete_event = transaction.prepare_cached(
                    "DELETE FROM tool_events WHERE session_key=? AND event_index=?",
                )?;
                let mut insert = transaction
                    .prepare_cached("INSERT INTO tool_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")?;
                let mut finding =
                    transaction.prepare_cached("INSERT INTO findings VALUES(?,?,?,?)")?;
                for &index in modified_indices {
                    if index < base_len
                        && seen.insert(index)
                        && let Some(event) = events.get(index)
                    {
                        delete_event.execute(params![key, index as i64])?;
                        insert_event(&mut insert, &mut finding, key, index, event)?;
                    }
                }
            }
            if base_len < events.len() {
                let mut insert = transaction
                    .prepare_cached("INSERT INTO tool_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")?;
                let mut finding =
                    transaction.prepare_cached("INSERT INTO findings VALUES(?,?,?,?)")?;
                for (offset, event) in events[base_len..].iter().enumerate() {
                    insert_event(&mut insert, &mut finding, key, base_len + offset, event)?;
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
        let mut query = self
            .connection
            .prepare_cached(
                "SELECT e.timestamp,e.tasks,e.calls,e.failed,e.retries,e.correction_turns,\
                 e.repeated_prompts,e.rapid_aborts,e.tool_failure_streaks,\
                 COALESCE(f0.count,0),COALESCE(f1.count,0),e.diagnostics \
                 FROM tool_events e \
                 LEFT JOIN findings f0 ON f0.session_key=e.session_key AND f0.event_index=e.event_index AND f0.kind=0 \
                 LEFT JOIN findings f1 ON f1.session_key=e.session_key AND f1.event_index=e.event_index AND f1.kind=1 \
                 WHERE e.session_key=? AND (? IS NULL OR e.timestamp>=?) AND (? IS NULL OR e.timestamp<?) \
                 ORDER BY e.event_index LIMIT ?",
            )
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
                subjects: metadata.subjects,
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
    diagnostics: crate::agent::Diagnostics,
    #[serde(default)]
    patterns: Vec<crate::analysis::Pattern>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subjects: Vec<crate::about::Subject>,
}

/// Totals that don't belong to a single event. They cover the whole file, not
/// only the report window.
pub(crate) struct Enrichments {
    pub counts: Counts,
    pub projects: Projects,
}

fn parse_enrichments(payload: &str) -> Option<Enrichments> {
    #[derive(serde::Deserialize)]
    struct Payload {
        projects: Projects,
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
    let parsed: Payload = serde_json::from_str(payload).ok()?;
    let counts = Counts {
        tool_stats: parsed.tool_stats,
        failure_categories: parsed.failure_categories,
        internal_advisor_messages: parsed.internal_advisor_messages,
        turns_with_errors: parsed.turns_with_errors,
        turns_with_three_plus_errors: parsed.turns_with_three_plus_errors,
        turns_with_fifty_plus_calls: parsed.turns_with_fifty_plus_calls,
        repeated_tool_approaches: parsed.repeated_tool_approaches,
        ..Counts::default()
    };
    Some(Enrichments {
        counts,
        projects: parsed.projects,
    })
}

fn insert_event(
    insert: &mut rusqlite::CachedStatement<'_>,
    finding: &mut rusqlite::CachedStatement<'_>,
    key: &str,
    index: usize,
    event: &Event,
) -> rusqlite::Result<()> {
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
        (event.diagnostics != crate::agent::Diagnostics::default() || !event.patterns.is_empty())
            .then(|| serde_json::to_string(&LocalMetadata {
                diagnostics: event.diagnostics.clone(),
                patterns: event.patterns.clone(),
                subjects: event.subjects.clone(),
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
    Ok(())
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

fn merge_event_diagnostics(
    report: &mut Report,
    timestamp: DateTime<Utc>,
    diagnostics: crate::agent::Diagnostics,
) {
    if diagnostics.replay.iter().any(|row| row.matches > 0) {
        let day = report
            .diagnostics
            .replay_days
            .entry(timestamp.date_naive())
            .or_default();
        for (total, sample) in day.iter_mut().zip(diagnostics.replay) {
            total.merge(sample);
        }
        debug_assert!(report.diagnostics.replay_days.len() <= 31);
    }
    report.diagnostics.merge(diagnostics);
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
    for event in events {
        if event.timestamp >= report.window_start && event.timestamp < report.window_end_exclusive {
            source_counts_mut(report, source).merge(&event.counts);
            merge_event_diagnostics(report, event.timestamp, event.diagnostics.clone());
        }
    }
}
