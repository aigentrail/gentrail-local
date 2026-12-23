use crate::records::RecordState;
use crate::report::Report;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, MAIN_DB, OpenFlags};
use std::path::Path;

/// Stream rows directly from an on-disk SQLite conversation database in
/// read-only mode without loading the entire file into memory.
pub(crate) fn scan_path(
    path: &Path,
    report: &mut Report,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    // Open with `mode=ro&immutable=1` first when reading cleanly closed or
    // oversized DBs so SQLite never tries to create `-shm` or run WAL recovery
    // (which fails under `PRAGMA query_only=ON` or read-only directories).
    let uri = format!("file:{}?mode=ro&immutable=1", path.display());
    if let Ok(connection) = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        return scan_connection(connection, report, history, detector);
    }
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "cannot open conversation database read-only")?;
    scan_connection(connection, report, history, detector)
}

pub(crate) fn scan(
    database: Vec<u8>,
    wal: Option<&[u8]>,
    report: &mut Report,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    let database = crate::sqlite_snapshot::materialize(database, wal)?;
    let mut connection =
        Connection::open_in_memory().map_err(|_| "cannot create conversation reader")?;
    connection
        .deserialize_read_exact(MAIN_DB, database.as_slice(), database.len(), true)
        .map_err(|_| "cannot decode conversation database")?;
    scan_connection(connection, report, history, detector)
}

fn scan_connection(
    mut connection: Connection,
    report: &mut Report,
    history: &mut Option<Vec<crate::history::Event>>,
    detector: Option<crate::records::ScanDetector>,
) -> Result<(), String> {
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|_| "cannot restrict conversation reader")?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(|_| "cannot restrict conversation reader")?;
    for (limit, value) in [
        (
            Limit::SQLITE_LIMIT_LENGTH,
            crate::scan::RECORD_BYTES_MAX as i32,
        ),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 4096),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
    ] {
        connection
            .set_limit(limit, value)
            .map_err(|_| "cannot restrict conversation reader")?;
    }
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")
        .map_err(|_| "cannot restrict conversation reader")?;
    let mut ticks = 0_u32;
    connection
        .progress_handler(
            1000,
            Some(move || {
                ticks += 1;
                ticks > 10_000
            }),
        )
        .map_err(|_| "cannot bound conversation query work")?;
    let table: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='steps' AND sql NOT LIKE 'CREATE VIRTUAL TABLE%')", [], |row| row.get(0))
        .map_err(|_| "cannot inspect conversation database")?;
    if !table {
        report.coverage.unsupported_files += 1;
        return Ok(());
    }
    let mut query = match connection.prepare("SELECT idx, step_payload FROM steps ORDER BY idx") {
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
    let mut previous = None;
    while let Some(row) = rows
        .next()
        .map_err(|_| "cannot read conversation database row")?
    {
        let index: i64 = row.get(0).map_err(|_| "invalid conversation step index")?;
        if index < 0 || previous.is_some_and(|previous| index <= previous) {
            return Err("invalid conversation step order".into());
        }
        previous = Some(index);
        let raw = row
            .get_ref(1)
            .map_err(|_| "cannot read conversation payload")?;
        match raw {
            rusqlite::types::ValueRef::Blob(bytes)
                if bytes.len() <= crate::scan::RECORD_BYTES_MAX =>
            {
                crate::agy::record_proto(bytes, &mut state, report)?
            }
            _ => report.coverage.invalid_records += 1,
        }
    }
    *history = state.history.take();
    state.finish(report);
    Ok(())
}

/// Extract tool-call observations and model usage records from a native
/// Antigravity SQLite conversation database (handling active WAL journals and
/// read-only directories safely).
pub(crate) fn extract_session_from_db(
    path: &Path,
    fallback_ns: u64,
    parse_args: bool,
) -> Result<crate::agy::AgyExtractedSession, String> {
    let wal_path = path.with_extension("db-wal");
    let wal = std::fs::metadata(&wal_path)
        .ok()
        .filter(|m| m.is_file() && m.len() > 0);
    // Without its journal, the database file can lack the latest rows.
    let mut stale = wal.is_some();
    let wal_bytes = wal
        .filter(|m| m.len() <= crate::scan::FILE_BYTES_MAX)
        .and_then(|_| std::fs::read(&wal_path).ok());

    let connection = if let Some(wal) = wal_bytes {
        let meta = std::fs::metadata(path).map_err(|_| "cannot stat conversation database")?;
        if meta.len() <= crate::scan::FILE_BYTES_MAX {
            let db_bytes = std::fs::read(path).map_err(|_| "cannot read conversation database")?;
            let image = crate::sqlite_snapshot::materialize(db_bytes, Some(&wal))?;
            let mut mem =
                Connection::open_in_memory().map_err(|_| "cannot create conversation reader")?;
            mem.deserialize_read_exact(MAIN_DB, image.as_slice(), image.len(), true)
                .map_err(|_| "cannot decode conversation database")?;
            stale = false;
            mem
        } else {
            open_readonly_db(path)?
        }
    } else {
        open_readonly_db(path)?
    };

    let mut session = extract_session_from_connection(connection, path, fallback_ns, parse_args)?;
    session.incomplete |= stale;
    Ok(session)
}

fn open_readonly_db(path: &Path) -> Result<Connection, String> {
    let uri = format!("file:{}?mode=ro&immutable=1", path.display());
    if let Ok(connection) = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        return Ok(connection);
    }
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "cannot open conversation database read-only".into())
}

fn configure_readonly_connection(connection: &mut Connection) -> Result<(), String> {
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|_| "cannot restrict conversation reader")?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(|_| "cannot restrict conversation reader")?;
    for (limit, value) in [
        (
            Limit::SQLITE_LIMIT_LENGTH,
            crate::scan::RECORD_BYTES_MAX as i32,
        ),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 4096),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
    ] {
        connection
            .set_limit(limit, value)
            .map_err(|_| "cannot restrict conversation reader")?;
    }
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")
        .map_err(|_| "cannot restrict conversation reader")?;
    let mut ticks = 0_u32;
    connection
        .progress_handler(
            1000,
            Some(move || {
                ticks += 1;
                ticks > 10_000
            }),
        )
        .map_err(|_| "cannot bound conversation query work")?;
    Ok(())
}

fn has_regular_table(connection: &Connection, name: &str) -> Result<bool, String> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1 AND sql NOT LIKE 'CREATE VIRTUAL TABLE%')",
            [name],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|_| "cannot inspect conversation database".into())
}

/// Visit rows in order until `visit` returns false. An absent table is empty.
/// `Ok(false)` means that reading stopped early, for example at an oversized
/// value or the query work limit, so a prefix never passes for the session.
fn read_rows(
    connection: &Connection,
    table: &str,
    sql: &str,
    mut visit: impl FnMut(&rusqlite::Row<'_>) -> bool,
) -> Result<bool, String> {
    if !has_regular_table(connection, table)? {
        return Ok(true);
    }
    let Ok(mut query) = connection.prepare(sql) else {
        return Ok(false);
    };
    let Ok(mut rows) = query.query([]) else {
        return Ok(false);
    };
    loop {
        match rows.next() {
            Ok(Some(row)) if visit(row) => {}
            Ok(None) => return Ok(true),
            _ => return Ok(false),
        }
    }
}

fn extract_session_from_connection(
    mut connection: Connection,
    path: &Path,
    fallback_ns: u64,
    parse_args: bool,
) -> Result<crate::agy::AgyExtractedSession, String> {
    configure_readonly_connection(&mut connection)?;
    let fallback_session = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_owned();
    let session_id = if has_regular_table(&connection, "trajectory_meta")? {
        connection
            .query_row(
                "SELECT trajectory_id FROM trajectory_meta LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_session)
    } else {
        fallback_session
    };

    let mut gen_rows = Vec::new();
    let mut seq = 0usize;
    let mut complete = read_rows(
        &connection,
        "gen_metadata",
        "SELECT idx, data FROM gen_metadata ORDER BY idx",
        |row| {
            if let Ok(rusqlite::types::ValueRef::Blob(bytes)) = row.get_ref(1)
                && let Some((gen_id, usage)) = crate::agy::decode_gen_metadata_row(bytes)
            {
                gen_rows.push((seq, gen_id, usage));
            }
            seq += 1;
            true
        },
    )?;

    let mut steps = Vec::new();
    let mut previous = None;
    complete &= read_rows(
        &connection,
        "steps",
        "SELECT idx, step_payload FROM steps ORDER BY idx",
        |row| {
            let Ok(index) = row.get::<_, i64>(0) else {
                return true;
            };
            if index < 0 || previous.is_some_and(|prev| index <= prev) {
                return false;
            }
            previous = Some(index);
            if let Ok(rusqlite::types::ValueRef::Blob(bytes)) = row.get_ref(1)
                && let Some(step) = crate::agy::decode_step_proto(bytes)
            {
                steps.push(step);
            }
            true
        },
    )?;

    let (tool_calls, usage_records) =
        crate::agy::extract_steps_for_import(steps, fallback_ns, &gen_rows, parse_args);
    Ok(crate::agy::AgyExtractedSession {
        session_id,
        tool_calls,
        usage_records,
        incomplete: !complete,
    })
}
