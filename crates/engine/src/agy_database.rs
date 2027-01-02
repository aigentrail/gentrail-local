//! Streaming read-only reader for native Antigravity SQLite conversation DBs.
//!
//! Opens databases without full-file RAM copies (Tier 1 immutable on-disk for
//! closed DBs, Tier 2 native WAL read snapshot when `-shm` exists, Tier 3
//! streaming 64 KiB on-disk WAL overlay for orphan WALs or read-only dirs) and
//! streams every protobuf blob incrementally via `sqlite3_blob_open`.

use crate::agy::{AgyImportAccumulator, StepIdentity};
use crate::agy_proto_stream::{AgyModelUsage, decode_gen_metadata_stream, decode_step_stream};
use crate::agy_usage::{Generations, UsageRow, UsageRows};
use crate::records::RecordState;
use crate::report::{ProjectMetrics, Report};
use crate::usage::{Response, Tokens};
use chrono::{DateTime, Utc};
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, MAIN_DB, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{NamedTempFile, TempDir};

/// Per-row SQLite VM opcode watchdog (`10_000 * 1000 = 10M` ops without
/// yielding a row stops corrupt cyclic B-trees without capping session length).
const WATCHDOG_TICKS_PER_ROW_MAX: u32 = 10_000;
/// How long a scan or an import waits for a lock.
const BUSY_WAIT: Duration = Duration::from_secs(1);
/// How long a hook waits for one, and for all of its lookups together.
const HOOK_BUSY_WAIT: Duration = Duration::from_millis(50);
const HOOK_WAIT: Duration = Duration::from_millis(150);

struct OpenedDatabase {
    connection: Connection,
    _snapshot: Option<Snapshot>,
    watchdog: Arc<AtomicU32>,
}

/// A private copy, which goes away with the connection.
enum Snapshot {
    File(#[allow(dead_code)] NamedTempFile),
    Folder(#[allow(dead_code)] TempDir),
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

fn try_open_live_wal(path: &Path, busy: Duration) -> Option<(Connection, Arc<AtomicU32>)> {
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let watchdog = configure_connection(&mut connection).ok()?;
    connection.busy_timeout(busy).ok()?;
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

/// Whether the rollback journal says that a transaction is open or was cut off.
/// Like SQLite, ignores a journal that is empty or starts with a zero, which some
/// journal modes keep after each transaction.
fn has_open_journal(path: &Path) -> Result<bool, String> {
    let journal = sibling_path(path, "-journal");
    match fs::symlink_metadata(&journal) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("cannot inspect conversation journal".into()),
    }
    let mut first = [0_u8; 1];
    let read = open_regular_file(&journal)?
        .read(&mut first)
        .map_err(|_| "cannot inspect conversation journal")?;
    Ok(read > 0 && first[0] != 0)
}

/// The size, the time and the place of a file, to see whether it changed.
fn file_state(file: &File) -> Result<(u64, SystemTime, u64), String> {
    let meta = file
        .metadata()
        .map_err(|_| "cannot inspect conversation database")?;
    let modified = meta
        .modified()
        .map_err(|_| "cannot inspect conversation database")?;
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let inode = 0;
    Ok((meta.len(), modified, inode))
}

/// Opens a database as it was before a transaction that is open or was cut off.
/// SQLite has to write to undo one, so it gets a private copy. The files of the
/// agent are only read.
fn open_rolled_back(path: &Path) -> Result<OpenedDatabase, String> {
    const CHANGED: &str = "conversation database changed while it was copied";
    /// The end of a journal that names a file which SQLite could delete.
    const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    let journal_path = sibling_path(path, "-journal");
    let mut database = open_regular_file(path)?;
    let mut journal = open_regular_file(&journal_path)?;
    let before = (file_state(&database)?, file_state(&journal)?);
    let mut end = [0_u8; 8];
    if journal
        .seek(SeekFrom::End(-8))
        .and_then(|_| journal.read_exact(&mut end))
        .and_then(|()| journal.rewind())
        .is_err()
        || end == JOURNAL_MAGIC
    {
        return Err("conversation rollback journal unsupported".into());
    }
    let folder = tempfile::tempdir().map_err(|_| "cannot create conversation snapshot")?;
    let copy = folder.path().join("conversation.db");
    for (from, to) in [
        (&mut database, copy.clone()),
        (&mut journal, sibling_path(&copy, "-journal")),
    ] {
        let mut to = File::create_new(to).map_err(|_| "cannot create conversation snapshot")?;
        io::copy(from, &mut to).map_err(|_| "cannot write conversation snapshot")?;
    }
    // The agent can go on writing meanwhile, or start again with new files.
    let again = (
        file_state(&open_regular_file(path)?)?,
        file_state(&open_regular_file(&journal_path).map_err(|_| CHANGED)?)?,
    );
    if again != before || (file_state(&database)?, file_state(&journal)?) != before {
        return Err(CHANGED.into());
    }
    {
        let mut writer = Connection::open_with_flags(
            &copy,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| "cannot open conversation snapshot")?;
        configure_connection(&mut writer)?;
        // The first read undoes the transaction.
        writer
            .query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(|_| "invalid conversation database")?;
    }
    if has_open_journal(&copy)? {
        return Err("cannot undo an open conversation transaction".into());
    }
    let (connection, watchdog) = open_immutable_file(&copy)?;
    Ok(OpenedDatabase {
        connection,
        _snapshot: Some(Snapshot::Folder(folder)),
        watchdog,
    })
}

/// Open a SQLite conversation database with O(1) RAM regardless of file size.
fn open_database(path: &Path) -> Result<OpenedDatabase, String> {
    let db_meta = fs::symlink_metadata(path).map_err(|_| "cannot inspect conversation database")?;
    if !db_meta.is_file() || db_meta.file_type().is_symlink() {
        return Err("conversation database must be a regular file".into());
    }
    let has_journal = has_open_journal(path)?;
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

    if has_journal {
        if has_wal {
            return Err("conversation has two journals".into());
        }
        return open_rolled_back(path);
    }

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
    if has_shm && let Some((connection, watchdog)) = try_open_live_wal(path, BUSY_WAIT) {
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
        _snapshot: Some(Snapshot::File(snapshot)),
        watchdog,
    })
}

/// Reads the database of another program where it is. Gives up if that needs a
/// copy, because a copy would also hold what the caller doesn't ask for.
pub(crate) fn read_in_place<T>(
    path: &Path,
    read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> Option<T> {
    open_regular_file(path).ok()?;
    if has_open_journal(path).ok()? {
        return None;
    }
    let size = |suffix| match fs::symlink_metadata(sibling_path(path, suffix)) {
        Ok(meta) if meta.is_file() => Some(Some(meta.len())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(None),
        _ => None,
    };
    let (connection, _watchdog) = match (size("-wal")?, size("-shm")?) {
        (None | Some(0), _) => open_immutable_file(path).ok()?,
        (Some(_), Some(_)) => try_open_live_wal(path, HOOK_BUSY_WAIT)?,
        (Some(_), None) => return None,
    };
    read(&connection).ok()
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

const BLOB_HASH_WINDOW: usize = 4096;

pub(crate) struct SqliteResume {
    pub last_idx: i64,
    pub prefix_count: i64,
    pub prefix_payload_bytes: i64,
    pub last_row_hash: [u8; 32],
    pub core_counts: crate::events::CoreCounts,
    pub prior_enrichments: crate::report::Counts,
    pub pre_finish_coverage: crate::report::Coverage,
    pub state: RecordState,
    pub prior_events: Vec<crate::events::Event>,
}

pub(crate) struct SqliteTailState {
    pub last_idx: i64,
    pub prefix_count: i64,
    pub prefix_payload_bytes: i64,
    pub last_row_hash: [u8; 32],
    pub pre_finish_coverage: crate::report::Coverage,
    pub state: RecordState,
}

pub(crate) struct SqliteScanOutcome {
    pub resumed: bool,
    pub base_history_len: usize,
    pub modified_history_indices: Vec<usize>,
    pub tail_state: Option<SqliteTailState>,
}

fn non_blob_row_hash() -> [u8; 32] {
    Sha256::digest(b"non-blob").into()
}

fn blob_prefix_suffix_hash(blob: &rusqlite::blob::Blob<'_>) -> Result<[u8; 32], String> {
    let len = blob.len();
    let mut hasher = Sha256::new();
    hasher.update(b"blob:");
    hasher.update((len as u64).to_le_bytes());
    let mut buf = [0_u8; BLOB_HASH_WINDOW];
    let head = len.min(BLOB_HASH_WINDOW);
    if head > 0 {
        blob.read_at_exact(&mut buf[..head], 0)
            .map_err(|_| "cannot read conversation blob head")?;
        hasher.update(&buf[..head]);
    }
    if len > BLOB_HASH_WINDOW {
        let tail = (len - BLOB_HASH_WINDOW).min(BLOB_HASH_WINDOW);
        let start = len - tail;
        blob.read_at_exact(&mut buf[..tail], start)
            .map_err(|_| "cannot read conversation blob tail")?;
        hasher.update(&buf[..tail]);
    }
    Ok(hasher.finalize().into())
}

fn verify_steps_prefix(
    connection: &Connection,
    watchdog: &AtomicU32,
    resume: &SqliteResume,
) -> bool {
    watchdog.store(0, Ordering::Relaxed);
    let Ok((count, min_idx, max_idx, payload_bytes)) = connection.query_row(
        "SELECT count(*), COALESCE(min(idx), -1), COALESCE(max(idx), -1), \
         COALESCE(sum(CASE WHEN typeof(step_payload)='blob' THEN length(step_payload) ELSE 0 END), 0) \
         FROM steps WHERE idx <= ?1",
        [resume.last_idx],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    ) else {
        return false;
    };
    if min_idx < 0
        || count != resume.prefix_count
        || max_idx != resume.last_idx
        || payload_bytes != resume.prefix_payload_bytes
    {
        return false;
    }
    watchdog.store(0, Ordering::Relaxed);
    let Ok((rowid, kind)) = connection.query_row(
        "SELECT rowid, typeof(step_payload) FROM steps WHERE idx = ?1",
        [resume.last_idx],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    ) else {
        return false;
    };
    let actual_hash = if kind == "blob" {
        let Ok(blob) = connection.blob_open(MAIN_DB, "steps", "step_payload", rowid, true) else {
            return false;
        };
        let Ok(hash) = blob_prefix_suffix_hash(&blob) else {
            return false;
        };
        hash
    } else {
        non_blob_row_hash()
    };
    actual_hash == resume.last_row_hash
}

/// Stream rows directly from an on-disk SQLite conversation database in
/// read-only mode without loading full files or large blobs into memory.
pub(crate) fn scan_path(
    path: &Path,
    report: &mut Report,
    history: &mut Option<Vec<crate::events::Event>>,
    detector: Option<crate::records::ScanDetector>,
    is_copy: &dyn Fn(u64) -> bool,
) -> Result<(), String> {
    scan_path_incremental(path, report, history, detector, None, is_copy).map(|_| ())
}

/// Where the places of the rows with tokens start, after those of all steps.
const USAGE_PLACES: u64 = 1 << 63;

fn usage_place(row: &UsageRow) -> u64 {
    USAGE_PLACES + row.place as u64
}

/// What tells whether two conversations have the same call of the model.
pub(crate) struct CallIdentity {
    pub(crate) place: u64,
    /// The time of its step.
    pub(crate) at: Option<DateTime<Utc>>,
    pub(crate) usage: AgyModelUsage,
}

/// Calls `visit` with the place of each step and with what identifies it, until it
/// returns false. Returns whether the conversation belongs to a subagent, and the
/// calls of the model if it was read to the end. Fails for
/// every order of steps that `scan_connection` rejects: a conversation that isn't
/// counted must not own a step, or a copy would leave it out and nothing counts it.
pub(crate) fn each_step(
    path: &Path,
    mut visit: impl FnMut(u64, StepIdentity) -> bool,
) -> Result<(bool, Vec<CallIdentity>), String> {
    let OpenedDatabase {
        connection,
        watchdog,
        ..
    } = &open_database(path)?;
    if !has_regular_table(connection, watchdog, "steps")? {
        return Err("no conversation steps".into());
    }
    let subagent = has_parent_references(connection, watchdog);
    watchdog.store(0, Ordering::Relaxed);
    let mut query = connection
        .prepare("SELECT rowid, idx FROM steps ORDER BY idx")
        .map_err(|_| "cannot query conversation database")?;
    let mut rows = query
        .query([])
        .map_err(|_| "cannot query conversation database")?;
    let mut previous = None;
    let mut generations = Generations::default();
    loop {
        watchdog.store(0, Ordering::Relaxed);
        let row = rows
            .next()
            .map_err(|_| "cannot read conversation database row")?;
        let Some(row) = row else {
            break;
        };
        let rowid: i64 = row.get(0).map_err(|_| "invalid conversation step rowid")?;
        let index: i64 = row.get(1).map_err(|_| "invalid conversation step index")?;
        let Ok(place) = u64::try_from(index) else {
            return Err("invalid conversation step order".into());
        };
        if previous.replace(place) >= Some(place) {
            return Err("invalid conversation step order".into());
        }
        let step = connection
            .blob_open(MAIN_DB, "steps", "step_payload", rowid, true)
            .ok()
            .and_then(|blob| decode_step_stream(&blob, true).ok());
        let Some(step) = step else {
            continue;
        };
        generations.add(&step, false, None);
        if let Some(step) = StepIdentity::of(&step)
            && !visit(place, step)
        {
            return Ok((subagent, Vec::new()));
        }
    }
    let rows = read_usage(connection, watchdog).unwrap_or_default().counted;
    let calls = rows.into_iter().map(|row| CallIdentity {
        place: usage_place(&row),
        at: generations.at(&row.generation_id),
        usage: row.usage,
    });
    Ok((subagent, calls.collect()))
}

/// Stream rows from an on-disk SQLite conversation database, resuming from
/// `idx > last_idx` when a valid prefix checkpoint is supplied.
pub(crate) fn scan_path_incremental(
    path: &Path,
    report: &mut Report,
    history: &mut Option<Vec<crate::events::Event>>,
    detector: Option<crate::records::ScanDetector>,
    resume: Option<SqliteResume>,
    is_copy: &dyn Fn(u64) -> bool,
) -> Result<SqliteScanOutcome, String> {
    let changed = modified(path).unwrap_or(UNIX_EPOCH);
    let opened = open_database(path)?;
    scan_connection(
        &opened,
        changed.into(),
        report,
        history,
        detector,
        resume,
        is_copy,
    )
}

fn scan_connection(
    opened: &OpenedDatabase,
    changed: DateTime<Utc>,
    report: &mut Report,
    history: &mut Option<Vec<crate::events::Event>>,
    detector: Option<crate::records::ScanDetector>,
    resume: Option<SqliteResume>,
    is_copy: &dyn Fn(u64) -> bool,
) -> Result<SqliteScanOutcome, String> {
    let (connection, watchdog) = (&opened.connection, &*opened.watchdog);
    if !has_regular_table(connection, watchdog, "steps")? {
        report.coverage.unsupported_files += 1;
        return Ok(SqliteScanOutcome {
            resumed: false,
            base_history_len: 0,
            modified_history_indices: Vec::new(),
            tail_state: None,
        });
    }
    let valid_resume = resume.filter(|r| verify_steps_prefix(connection, watchdog, r));
    let (
        resumed,
        start_after_idx,
        mut previous,
        mut prefix_count,
        mut prefix_payload_bytes,
        mut last_row_hash,
        mut state,
    ) = if let Some(resume) = valid_resume {
        let base_len = resume.prior_events.len();
        report.coverage = resume.pre_finish_coverage;
        resume.core_counts.apply_to(&mut report.agy);
        report.agy.merge_enrichments(&resume.prior_enrichments);
        let mut state = resume.state;
        state.base_history_len = base_len;
        state.modified_history_indices.clear();
        state.history = Some(resume.prior_events);
        state.detector = detector;
        (
            true,
            resume.last_idx,
            Some(resume.last_idx),
            resume.prefix_count,
            resume.prefix_payload_bytes,
            Some(resume.last_row_hash),
            state,
        )
    } else {
        let mut state = RecordState::default();
        state.history = history.take();
        state.detector = detector;
        (false, -1_i64, None, 0_i64, 0_i64, None, state)
    };
    let base_history_len = state.base_history_len;
    watchdog.store(0, Ordering::Relaxed);
    let sql = if resumed {
        "SELECT rowid, idx, typeof(step_payload) FROM steps WHERE idx > ?1 ORDER BY idx"
    } else {
        "SELECT rowid, idx, typeof(step_payload) FROM steps ORDER BY idx"
    };
    let mut query = match connection.prepare(sql) {
        Ok(query) => query,
        Err(_) => {
            report.coverage.unsupported_files += 1;
            return Ok(SqliteScanOutcome {
                resumed: false,
                base_history_len: 0,
                modified_history_indices: Vec::new(),
                tail_state: None,
            });
        }
    };
    let mut rows = if resumed {
        query.query([start_after_idx])
    } else {
        query.query([])
    }
    .map_err(|_| "cannot query conversation database")?;
    if has_parent_references(connection, watchdog) {
        state.mark_subagent();
    }
    let mut last_new_row: Option<(i64, bool)> = None;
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
        prefix_count += 1;
        state.is_copy = is_copy(index as u64);
        let kind = row
            .get_ref(2)
            .ok()
            .and_then(|v| v.as_str().ok())
            .unwrap_or("");
        if kind != "blob" {
            last_new_row = Some((rowid, false));
            report.coverage.invalid_records += 1;
            continue;
        }
        let Ok(blob) = connection.blob_open(MAIN_DB, "steps", "step_payload", rowid, true) else {
            last_new_row = Some((rowid, false));
            report.coverage.invalid_records += 1;
            continue;
        };
        prefix_payload_bytes += blob.len() as i64;
        last_new_row = Some((rowid, true));
        match decode_step_stream(&blob, true) {
            Ok(step) => {
                let at = StepIdentity::of(&step).map(|step| step.at);
                let counted = !state.is_copy && at.is_some_and(|at| report.covers(at));
                state.generations.add(&step, counted, None);
                crate::agy::record_stream_step(&blob, step, &mut state, report)?;
            }
            Err(_) => report.coverage.invalid_records += 1,
        }
    }
    if let Some((rowid, is_blob)) = last_new_row {
        last_row_hash = if is_blob {
            connection
                .blob_open(MAIN_DB, "steps", "step_payload", rowid, true)
                .ok()
                .and_then(|blob| blob_prefix_suffix_hash(&blob).ok())
        } else {
            Some(non_blob_row_hash())
        };
    }
    *history = state.history.take();
    let modified_history_indices = std::mem::take(&mut state.modified_history_indices);
    let pre_finish_coverage = report.coverage.clone();
    // A row can come or change after its step, so each scan reads all of them.
    let usage = read_usage(connection, watchdog).unwrap_or_default();
    count_usage(&usage, changed, &mut state, report, is_copy);
    state.finish(report);
    let tail_state = match (previous, last_row_hash) {
        (Some(last_idx), Some(last_row_hash)) if report.coverage.bounded.is_none() => {
            Some(SqliteTailState {
                last_idx,
                prefix_count,
                prefix_payload_bytes,
                last_row_hash,
                pre_finish_coverage,
                state,
            })
        }
        _ => None,
    };
    Ok(SqliteScanOutcome {
        resumed,
        base_history_len,
        modified_history_indices,
        tail_state,
    })
}

/// Counts the calls of the model as an import sends them.
fn count_usage(
    rows: &UsageRows,
    changed: DateTime<Utc>,
    state: &mut RecordState,
    report: &Report,
    is_copy: &dyn Fn(u64) -> bool,
) {
    let mut missing = state.generations.miss_usage(rows);
    let mut metrics = ProjectMetrics::default();
    // Rows with the same time, model and counts are one call, as in the web app. With
    // other counts, the time is not that of a single call, and all of them count.
    let mut same_time = BTreeMap::<_, BTreeSet<_>>::new();
    for row in &rows.counted {
        if let Some(at) = state.generations.at(&row.generation_id) {
            let place = (at, row.usage.model.as_str());
            same_time.entry(place).or_default().insert(&row.usage);
        }
    }
    let mut seen = BTreeSet::new();
    for row in rows.counted.iter().filter(|row| !is_copy(usage_place(row))) {
        let step = state.generations.at(&row.generation_id);
        if let Some(at) = step {
            let place = (at, row.usage.model.as_str());
            let single = same_time.get(&place).is_some_and(|usage| usage.len() == 1);
            if single && !seen.insert(place) {
                continue;
            }
        }
        let at = step.unwrap_or(changed);
        if !report.covers(at) {
            // The call was before the file changed, but nothing says when.
            missing |= step.is_none() && at >= report.window_end_exclusive;
            continue;
        }
        let tokens = |count: i64| u64::try_from(count).unwrap_or(0);
        metrics.add_model(&row.usage.model);
        metrics.usage_span = crate::report::join_spans(metrics.usage_span, Some((at, at)));
        Response {
            model: Some(row.usage.model.clone()),
            tokens: Tokens {
                input: tokens(row.usage.input_tokens),
                output: tokens(row.usage.output_tokens),
                cache_read: tokens(row.usage.cache_read_tokens),
                ..Tokens::default()
            },
            ..Response::default()
        }
        .add_to(&mut metrics);
    }
    metrics.sessions_without_usage = u32::from(missing);
    state.usage = (missing || !rows.counted.is_empty()).then_some(metrics);
}

/// Reads the table with the tokens of each call of the model.
fn read_usage(connection: &Connection, watchdog: &AtomicU32) -> Result<UsageRows, String> {
    let mut usage = UsageRows {
        complete: true,
        ..UsageRows::default()
    };
    if !has_regular_table(connection, watchdog, "gen_metadata")? {
        return Ok(usage);
    }
    watchdog.store(0, Ordering::Relaxed);
    let query =
        connection.prepare("SELECT rowid, idx, typeof(data) FROM gen_metadata ORDER BY idx");
    let Ok(mut query) = query else {
        usage.complete = false;
        return Ok(usage);
    };
    let Ok(mut rows) = query.query([]) else {
        usage.complete = false;
        return Ok(usage);
    };
    for place in 0.. {
        watchdog.store(0, Ordering::Relaxed);
        let row = match rows.next() {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(_) => {
                usage.complete = false;
                break;
            }
        };
        let kind = row.get_ref(2).ok().and_then(|v| v.as_str().ok());
        if kind == Some("null") {
            continue;
        }
        let decoded = row
            .get::<_, i64>(0)
            .ok()
            .filter(|_| kind == Some("blob"))
            .and_then(|rowid| {
                let table = "gen_metadata";
                connection
                    .blob_open(MAIN_DB, table, "data", rowid, true)
                    .ok()
            })
            .and_then(|blob| decode_gen_metadata_stream(&blob).ok());
        match decoded {
            Some((generation_id, Some(counts))) => usage.counted.push(UsageRow {
                place,
                generation_id,
                usage: counts,
            }),
            Some((generation_id, None)) => usage.without_usage.push(generation_id),
            None => usage.complete = false,
        }
    }
    Ok(usage)
}

/// When a conversation last changed, also if that is only in its write-ahead log.
/// It stands for the time of a call of the model if its steps have none.
pub fn modified(path: &Path) -> Option<SystemTime> {
    let time = |path: &Path| fs::metadata(path).and_then(|meta| meta.modified()).ok();
    let extension = path.extension().and_then(|extension| extension.to_str());
    let log = matches!(extension, Some("db" | "sqlite" | "sqlite3"));
    time(path).max(log.then(|| time(&sibling_path(path, "-wal"))).flatten())
}

/// Extract tool-call observations and model usage records from a native
/// Antigravity SQLite conversation database using streaming page and blob I/O.
pub fn extract_session_from_db(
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

    let usage = read_usage(connection, watchdog)?;
    let mut complete = usage.complete;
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
                                    Ok(blob) => match decode_step_stream(&blob, false) {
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

    let (tool_calls, usage_records) = acc.finish(usage.counted);
    Ok(crate::agy::AgyExtractedSession {
        session_id,
        cascade_id,
        has_parent_refs,
        tool_calls,
        usage_records,
        incomplete: !complete,
    })
}

pub fn read_trajectory_id_for_db(path: &Path) -> Option<String> {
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

/// The session IDs that an import gives these conversations, for a hook. A hook
/// names a conversation by the name of its file, and an import by the trajectory
/// ID in it. Returns `None` for a conversation whose file is missing, locked or slow
/// to read. Never copies a file, and never waits for longer than
/// `HOOK_WAIT`.
pub fn trajectory_ids_for_hook(
    home: &Path,
    conversations: [Option<&str>; 2],
) -> [Option<String>; 2] {
    let home = home.to_owned();
    let names = conversations.map(|name| name.map(str::to_owned));
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    // A disk can stall for longer than any limit of SQLite, so don't wait for the
    // thread. It ends with the hook.
    let started = std::thread::Builder::new().spawn(move || {
        let ids = names.map(|name| hook_trajectory_id(&home, &name?));
        let _ = send.send(ids);
    });
    started
        .ok()
        .and_then(|_| receive.recv_timeout(HOOK_WAIT).ok())
        .unwrap_or_default()
}

fn hook_trajectory_id(home: &Path, conversation: &str) -> Option<String> {
    // It becomes the name of a file.
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    if conversation.is_empty() || conversation.len() > 128 || !conversation.bytes().all(is_name) {
        return None;
    }
    let home = home.canonicalize().ok()?;
    let mut found = None;
    for root in crate::transcript_files::roots(crate::report::Source::Agy) {
        let Ok(folder) = home.join(root).canonicalize() else {
            continue;
        };
        if !folder.starts_with(&home) {
            continue;
        }
        for extension in ["db", "sqlite", "sqlite3"] {
            let path = folder.join(format!("{conversation}.{extension}"));
            if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
                continue;
            }
            let writing = has_open_journal(&path).ok()?;
            let (connection, watchdog) = open_for_hook(&path)?;
            let (id, cascade) =
                read_trajectory_ids(&connection, &watchdog, conversation.to_owned()).ok()?;
            // Half of a transaction can be in the file. The ID stays the same for a
            // whole conversation, so take it if the row names this one.
            if writing && cascade.as_deref() != Some(conversation) {
                return None;
            }
            // Copies in two folders can only name the session if they agree.
            if found.as_ref().is_some_and(|found| *found != id) {
                return None;
            }
            found = Some(id);
        }
    }
    found
}

/// Opens a database that the agent can be writing, without a lock that it would
/// have to wait for.
fn open_for_hook(path: &Path) -> Option<(Connection, Arc<AtomicU32>)> {
    let size = |suffix: &str| match fs::symlink_metadata(sibling_path(path, suffix)) {
        Ok(meta) => meta.is_file().then_some(meta.len()),
        Err(error) => (error.kind() == io::ErrorKind::NotFound).then_some(0),
    };
    if size("-wal")? == 0 {
        return open_immutable_file(path).ok();
    }
    if size("-shm")? == 0 {
        return None;
    }
    try_open_live_wal(path, HOOK_BUSY_WAIT)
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
