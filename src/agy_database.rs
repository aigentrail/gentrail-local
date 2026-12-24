//! Streaming read-only reader for native Antigravity SQLite conversation DBs.
//!
//! Opens databases without full-file RAM copies (Tier 1 immutable on-disk for
//! closed DBs, Tier 2 native WAL read snapshot when `-shm` exists, Tier 3
//! streaming 64 KiB on-disk WAL overlay for orphan WALs or read-only dirs) and
//! streams every protobuf blob incrementally via `sqlite3_blob_open`.

use crate::agy::AgyImportAccumulator;
use crate::agy_proto_stream::{
    decode_gen_metadata_stream, decode_import_step_stream, decode_scan_step_stream,
};
use crate::records::RecordState;
use crate::report::Report;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, MAIN_DB, OpenFlags};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tempfile::NamedTempFile;

/// Per-row SQLite VM opcode watchdog (`10_000 * 1000 = 10M` ops without
/// yielding a row stops corrupt cyclic B-trees without capping session length).
const WATCHDOG_TICKS_PER_ROW_MAX: u32 = 10_000;

struct OpenedDatabase {
    connection: Connection,
    _snapshot: Option<NamedTempFile>,
    watchdog: Arc<AtomicU32>,
}

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn sqlite_uri(path: &Path, query: &str) -> String {
    let raw = path.to_string_lossy();
    let mut encoded = String::with_capacity(raw.len() + query.len() + 8);
    encoded.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3f"),
            '#' => encoded.push_str("%23"),
            _ => encoded.push(ch),
        }
    }
    encoded.push('?');
    encoded.push_str(query);
    encoded
}

fn open_regular_file(path: &Path) -> Result<File, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "cannot inspect conversation database")?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("conversation database must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|_| "cannot open conversation database".to_owned())
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|_| "cannot open conversation database".to_owned())
    }
}

fn configure_connection(connection: &mut Connection) -> Result<Arc<AtomicU32>, String> {
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|_| "cannot restrict conversation reader")?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(|_| "cannot restrict conversation reader")?;
    for (limit, value) in [
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 4096),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
    ] {
        connection
            .set_limit(limit, value)
            .map_err(|_| "cannot restrict conversation reader")?;
    }
    connection
        .execute_batch(
            "PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2000; PRAGMA mmap_size=0;",
        )
        .map_err(|_| "cannot restrict conversation reader")?;
    let watchdog = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&watchdog);
    connection
        .progress_handler(
            1000,
            Some(move || counter.fetch_add(1, Ordering::Relaxed) >= WATCHDOG_TICKS_PER_ROW_MAX),
        )
        .map_err(|_| "cannot bound conversation query work")?;
    Ok(watchdog)
}

fn open_immutable_file(path: &Path) -> Result<(Connection, Arc<AtomicU32>), String> {
    let uri = sqlite_uri(path, "mode=ro&immutable=1");
    let mut connection = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "cannot open conversation database read-only".to_owned())?;
    let watchdog = configure_connection(&mut connection)?;
    // Verify SQLite header/schema pages are actually readable before continuing.
    watchdog.store(0, Ordering::Relaxed);
    connection
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|_| "invalid conversation database".to_owned())?;
    Ok((connection, watchdog))
}

fn try_open_live_wal(path: &Path) -> Option<(Connection, Arc<AtomicU32>)> {
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let watchdog = configure_connection(&mut connection).ok()?;
    connection.execute_batch("PRAGMA busy_timeout=1000;").ok()?;
    // Acquire a consistent MVCC WAL read snapshot across all tables.
    watchdog.store(0, Ordering::Relaxed);
    connection.execute_batch("BEGIN;").ok()?;
    connection
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
            row.get::<_, i64>(0)
        })
        .ok()?;
    Some((connection, watchdog))
}

/// Open a SQLite conversation database with O(1) RAM regardless of file size.
fn open_database(path: &Path) -> Result<OpenedDatabase, String> {
    let db_meta = fs::symlink_metadata(path).map_err(|_| "cannot inspect conversation database")?;
    if !db_meta.is_file() || db_meta.file_type().is_symlink() {
        return Err("conversation database must be a regular file".into());
    }
    let journal_path = sibling_path(path, "-journal");
    match fs::symlink_metadata(&journal_path) {
        Ok(_) => return Err("conversation rollback journal unsupported".into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("cannot inspect conversation journal".into()),
    }

    let wal_path = sibling_path(path, "-wal");
    let has_wal = match fs::symlink_metadata(&wal_path) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("conversation journal must be a regular file".into());
            }
            meta.len() > 0
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => return Err("cannot inspect conversation journal".into()),
    };

    let shm_path = sibling_path(path, "-shm");
    let has_shm = match fs::symlink_metadata(&shm_path) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("conversation shared-memory index must be a regular file".into());
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => return Err("cannot inspect conversation shared-memory index".into()),
    };

    // Tier 1: No non-empty WAL -> open directly on disk with immutable=1.
    if !has_wal {
        let (connection, watchdog) = open_immutable_file(path)?;
        return Ok(OpenedDatabase {
            connection,
            _snapshot: None,
            watchdog,
        });
    }

    // Tier 2: Active WAL with existing -shm -> zero-copy native SQLite MVCC read.
    if has_shm && let Some((connection, watchdog)) = try_open_live_wal(path) {
        return Ok(OpenedDatabase {
            connection,
            _snapshot: None,
            watchdog,
        });
    }

    // Tier 3: Orphan WAL without -shm or read-only directory -> stream-overlay
    // committed WAL frames into a private 0600 temp file using 64 KiB buffers.
    let mut db_file = open_regular_file(path)?;
    let mut wal_file = open_regular_file(&wal_path)?;
    let snapshot = crate::sqlite_snapshot::materialize_to_file(&mut db_file, Some(&mut wal_file))?;
    let (connection, watchdog) = open_immutable_file(snapshot.path())?;
    Ok(OpenedDatabase {
        connection,
        _snapshot: Some(snapshot),
        watchdog,
    })
}

fn has_regular_table(
    connection: &Connection,
    watchdog: &AtomicU32,
    name: &str,
) -> Result<bool, String> {
    watchdog.store(0, Ordering::Relaxed);
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1 AND sql NOT LIKE 'CREATE VIRTUAL TABLE%')",
            [name],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|_| "cannot inspect conversation database".into())
}

/// Stream rows directly from an on-disk SQLite conversation database in
/// read-only mode without loading full files or large blobs into memory.
pub(crate) fn scan_path(
    path: &Path,
    report: &mut Report,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    let opened = open_database(path)?;
    scan_connection(
        &opened.connection,
        &opened.watchdog,
        report,
        history,
        detector,
    )
}

fn scan_connection(
    connection: &Connection,
    watchdog: &AtomicU32,
    report: &mut Report,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    if !has_regular_table(connection, watchdog, "steps")? {
        report.coverage.unsupported_files += 1;
        return Ok(());
    }
    watchdog.store(0, Ordering::Relaxed);
    let mut query = match connection
        .prepare("SELECT rowid, idx, typeof(step_payload) FROM steps ORDER BY idx")
    {
        Ok(query) => query,
        Err(_) => {
            report.coverage.unsupported_files += 1;
            return Ok(());
        }
    };
    let mut rows = query
        .query([])
        .map_err(|_| "cannot query conversation database")?;
    let mut state = RecordState::default();
    state.history = history.take();
    state.detector = detector;
    if has_parent_references(connection, watchdog) {
        state.mark_subagent();
    }
    let mut previous = None;
    loop {
        watchdog.store(0, Ordering::Relaxed);
        let Some(row) = rows
            .next()
            .map_err(|_| "cannot read conversation database row")?
        else {
            break;
        };
        let rowid: i64 = row.get(0).map_err(|_| "invalid conversation step rowid")?;
        let index: i64 = row.get(1).map_err(|_| "invalid conversation step index")?;
        if index < 0 || previous.is_some_and(|previous| index <= previous) {
            return Err("invalid conversation step order".into());
        }
        previous = Some(index);
        let kind = row
            .get_ref(2)
            .ok()
            .and_then(|v| v.as_str().ok())
            .unwrap_or("");
        if kind != "blob" {
            report.coverage.invalid_records += 1;
            continue;
        }
        let Ok(blob) = connection.blob_open(MAIN_DB, "steps", "step_payload", rowid, true) else {
            report.coverage.invalid_records += 1;
            continue;
        };
        match decode_scan_step_stream(&blob) {
            Ok(step) => crate::agy::record_stream_step(&blob, step, &mut state, report)?,
            Err(_) => report.coverage.invalid_records += 1,
        }
    }
    *history = state.history.take();
    state.finish(report);
    Ok(())
}

/// Extract tool-call observations and model usage records from a native
/// Antigravity SQLite conversation database using streaming page and blob I/O.
pub(crate) fn extract_session_from_db(
    path: &Path,
    fallback_ns: u64,
    parse_args: bool,
    client_name: &'static str,
) -> Result<crate::agy::AgyExtractedSession, String> {
    let opened = open_database(path)?;
    extract_session_from_connection(
        &opened.connection,
        &opened.watchdog,
        path,
        fallback_ns,
        parse_args,
        client_name,
    )
}

fn extract_session_from_connection(
    connection: &Connection,
    watchdog: &AtomicU32,
    path: &Path,
    fallback_ns: u64,
    parse_args: bool,
    client_name: &'static str,
) -> Result<crate::agy::AgyExtractedSession, String> {
    let fallback_session = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_owned();
    let (session_id, cascade_id) = read_trajectory_ids(connection, watchdog, fallback_session)?;
    let has_parent_refs = has_parent_references(connection, watchdog);

    let mut complete = true;
    let mut gen_rows = Vec::new();
    if has_regular_table(connection, watchdog, "gen_metadata")? {
        watchdog.store(0, Ordering::Relaxed);
        match connection.prepare("SELECT rowid, idx, typeof(data) FROM gen_metadata ORDER BY idx") {
            Ok(mut query) => match query.query([]) {
                Ok(mut rows) => {
                    let mut seq = 0_usize;
                    loop {
                        watchdog.store(0, Ordering::Relaxed);
                        match rows.next() {
                            Ok(Some(row)) => {
                                let rowid = row.get::<_, i64>(0).ok();
                                let kind = row
                                    .get_ref(2)
                                    .ok()
                                    .and_then(|v| v.as_str().ok())
                                    .unwrap_or("");
                                if let Some(rowid) = rowid
                                    && kind == "blob"
                                {
                                    match connection.blob_open(
                                        MAIN_DB,
                                        "gen_metadata",
                                        "data",
                                        rowid,
                                        true,
                                    ) {
                                        Ok(blob) => match decode_gen_metadata_stream(&blob) {
                                            Ok(Some((gen_id, usage))) => {
                                                gen_rows.push((seq, gen_id, usage));
                                            }
                                            Ok(None) => {}
                                            Err(_) => complete = false,
                                        },
                                        Err(_) => complete = false,
                                    }
                                } else if kind != "null" {
                                    complete = false;
                                }
                                seq += 1;
                            }
                            Ok(None) => break,
                            Err(_) => {
                                complete = false;
                                break;
                            }
                        }
                    }
                }
                Err(_) => complete = false,
            },
            Err(_) => complete = false,
        }
    }

    let mut acc = AgyImportAccumulator::new(fallback_ns, parse_args, client_name);
    if has_regular_table(connection, watchdog, "steps")? {
        watchdog.store(0, Ordering::Relaxed);
        match connection.prepare("SELECT rowid, idx, typeof(step_payload) FROM steps ORDER BY idx")
        {
            Ok(mut query) => match query.query([]) {
                Ok(mut rows) => {
                    let mut previous = None;
                    loop {
                        watchdog.store(0, Ordering::Relaxed);
                        match rows.next() {
                            Ok(Some(row)) => {
                                let Ok(rowid) = row.get::<_, i64>(0) else {
                                    complete = false;
                                    continue;
                                };
                                let Ok(index) = row.get::<_, i64>(1) else {
                                    continue;
                                };
                                if index < 0 || previous.is_some_and(|prev| index <= prev) {
                                    complete = false;
                                    break;
                                }
                                previous = Some(index);
                                let kind = row
                                    .get_ref(2)
                                    .ok()
                                    .and_then(|v| v.as_str().ok())
                                    .unwrap_or("");
                                if kind != "blob" {
                                    complete = false;
                                    continue;
                                }
                                match connection.blob_open(
                                    MAIN_DB,
                                    "steps",
                                    "step_payload",
                                    rowid,
                                    true,
                                ) {
                                    Ok(blob) => match decode_import_step_stream(&blob) {
                                        Ok(step) => acc.push_stream_step(&blob, step),
                                        Err(_) => complete = false,
                                    },
                                    Err(_) => complete = false,
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                complete = false;
                                break;
                            }
                        }
                    }
                }
                Err(_) => complete = false,
            },
            Err(_) => complete = false,
        }
    }

    let (tool_calls, usage_records) = acc.finish(gen_rows);
    Ok(crate::agy::AgyExtractedSession {
        session_id,
        cascade_id,
        has_parent_refs,
        tool_calls,
        usage_records,
        incomplete: !complete,
    })
}

pub(crate) fn read_trajectory_id_for_db(path: &Path) -> Option<String> {
    let opened = open_database(path).ok()?;
    let fallback = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_owned();
    read_trajectory_ids(&opened.connection, &opened.watchdog, fallback)
        .ok()
        .map(|(session_id, _)| session_id)
}

fn read_trajectory_ids(
    connection: &Connection,
    watchdog: &AtomicU32,
    fallback_session: String,
) -> Result<(String, Option<String>), String> {
    if !has_regular_table(connection, watchdog, "trajectory_meta")? {
        return Ok((fallback_session, None));
    }
    watchdog.store(0, Ordering::Relaxed);
    if let Ok((traj, cascade)) = connection.query_row(
        "SELECT substr(trajectory_id, 1, 256), substr(cascade_id, 1, 256) FROM trajectory_meta LIMIT 1",
        [],
        |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, Option<String>>(1)?)),
    ) {
        let session_id = traj
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_session);
        let cascade_id = cascade.filter(|s| !s.trim().is_empty());
        return Ok((session_id, cascade_id));
    }
    watchdog.store(0, Ordering::Relaxed);
    let session_id = connection
        .query_row(
            "SELECT substr(trajectory_id, 1, 256) FROM trajectory_meta LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_session);
    Ok((session_id, None))
}

fn has_parent_references(connection: &Connection, watchdog: &AtomicU32) -> bool {
    if !has_regular_table(connection, watchdog, "parent_references").unwrap_or(false) {
        return false;
    }
    watchdog.store(0, Ordering::Relaxed);
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM parent_references LIMIT 1)",
            [],
            |row| row.get::<_, bool>(0),
        )
        .unwrap_or(false)
}
