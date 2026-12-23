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
