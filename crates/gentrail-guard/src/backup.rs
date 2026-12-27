//! Versioned logical backups. Only local, compiled-in names enter SQL. No archive
//! can supply a file path, executable, service endpoint, consent record or query.
use crate::rule_engine;
use gentrail_core::history::History;
use gentrail_core::hook_files::{self, Target};
use rusqlite::{
    Connection, params_from_iter,
    types::{Value, ValueRef},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
};

const VERSION: &str = "gentrail-local-backup-v1";
const LIMIT: u64 = 512 << 20;
// SQLite rows and user rules are capped at one MiB before JSON escaping.
const LINE_MAX: u64 = 7 << 20;
const INVALID: &str = "invalid, incomplete or incompatible Gentrail Local backup";
const WRITE: &str = "cannot write private backup";
const DATABASE: &str = "cannot access local history for backup or restore";
const CONFLICT: &str =
    "local data exists. Back it up first, then use restore --replace to overwrite it";
const RULES: &str = ".config/gentrail/rules.json";
// Parent rows must precede their children. Changes to column order require a new version.
const TABLES: &[&str] = &[
    "revisions",
    "sessions",
    "tool_events",
    "findings",
    "work_preferences",
    "recommendation_preferences",
    "recommendation_impact",
    "recommendation_progress",
    "recommendation_observations",
    "recommendation_scans",
    "recommendation_state",
    "scan_reports",
];

fn open(home: &Path) -> Result<History, String> {
    let history = History::open(home)?;
    gentrail_core::preferences::load_work(&history)?;
    gentrail_core::preferences::load(&history)?;
    gentrail_core::impact::initialize(&history.connection)?;
    gentrail_core::recommendation_state::initialize(&history.connection).map_err(|_| DATABASE)?;
    Ok(history)
}

pub fn save(home: &Path, path: &Path) -> Result<(), String> {
    let home = home.canonicalize().map_err(|_| DATABASE)?;
    let history = open(&home)?;
    let rules = Target::open(&home.join(RULES), false, false)?
        .map(|target| target.read())
        .transpose()?
        .flatten();
    if let Some(bytes) = &rules {
        rule_engine::validate(bytes)?;
    }
    let rules = rules
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| "invalid user rules")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if parent
        .canonicalize()
        .map_err(|_| WRITE)?
        .join(path.file_name().ok_or(WRITE)?)
        == home.join(RULES)
    {
        return Err("choose a backup file outside user rules".into());
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| WRITE)?;
    let mut output = BufWriter::new(temp.as_file_mut());
    let mut digest = Sha256::new();
    let mut size = 65u64;
    let mut line = |bytes: &[u8]| -> Result<(), String> {
        let length = bytes.len() as u64 + 1;
        size += length;
        if size > LIMIT || length > LINE_MAX {
            return Err("backup exceeds size limit".into());
        }
        digest.update(bytes);
        digest.update(b"\n");
        output
            .write_all(bytes)
            .and_then(|()| output.write_all(b"\n"))
            .map_err(|_| WRITE.into())
    };
    line(VERSION.as_bytes())?;
    line(&serde_json::to_vec(&rules).map_err(|_| WRITE)?)?;
    for table in TABLES {
        line(table.as_bytes())?;
        let mut query = history
            .connection
            .prepare(&format!("SELECT * FROM {table}"))
            .map_err(|_| DATABASE)?;
        let columns = query.column_count();
        let mut rows = query.query([]).map_err(|_| DATABASE)?;
        while let Some(row) = rows.next().map_err(|_| DATABASE)? {
            let mut values = Vec::with_capacity(columns);
            for column in 0..columns {
                values.push(match row.get_ref(column).map_err(|_| DATABASE)? {
                    ValueRef::Integer(n) => Some(Cell::Integer(n)),
                    ValueRef::Text(text) => Some(Cell::Text(
                        std::str::from_utf8(text).map_err(|_| DATABASE)?.to_owned(),
                    )),
                    ValueRef::Null => None,
                    _ => return Err(DATABASE.into()),
                });
            }
            line(&serde_json::to_vec(&values).map_err(|_| WRITE)?)?;
        }
        line(b"")?;
    }
    writeln!(output, "{:x}", digest.finalize())
        .and_then(|()| output.flush())
        .map_err(|_| WRITE)?;
    drop(output);
    temp.as_file().sync_all().map_err(|_| WRITE)?;
    temp.persist_noclobber(path)
        .map_err(|_| "cannot save backup. Choose a new private file")?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Cell {
    Integer(i64),
    Text(String),
}

/// Opens an owner-only, single-link regular backup without following a final symlink.
fn open_backup(path: &Path) -> Result<std::fs::File, String> {
    const REFUSED: &str = "expected an owner-only backup file (0600) up to 512 MiB";
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
    );
    // FILE_FLAG_OPEN_REPARSE_POINT opens a symlink itself, which is not a file.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0020_0000);
    let file = options.open(path).map_err(|_| "cannot open backup file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|_| INVALID)?;
        if meta.mode() & 0o077 != 0 || meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(REFUSED.into());
        }
    }
    // Windows profiles grant owner-only access through inherited ACLs.
    let file = cap_std::fs::File::from_std(file);
    let meta = file.metadata().map_err(|_| INVALID)?;
    if !meta.is_file() || cap_fs_ext::MetadataExt::nlink(&meta) != 1 || meta.len() > LIMIT {
        return Err(REFUSED.into());
    }
    Ok(file.into_std())
}

pub fn restore(home: &Path, path: &Path, replace: bool) -> Result<(), String> {
    let file = open_backup(path)?;
    let mut input = BufReader::new(file.take(LIMIT + 1));
    let mut digest = Sha256::new();
    let mut line = || -> Result<String, String> {
        let mut text = String::new();
        input
            .by_ref()
            .take(LINE_MAX)
            .read_line(&mut text)
            .map_err(|_| INVALID)?;
        digest.update(text.as_bytes());
        if text.pop() != Some('\n') {
            return Err(INVALID.into());
        }
        Ok(text)
    };
    if line()? != VERSION {
        return Err(INVALID.into());
    }
    let rules: Option<String> = serde_json::from_str(&line()?).map_err(|_| INVALID)?;
    if let Some(text) = &rules {
        rule_engine::validate(text.as_bytes())?;
    }
    let home = home.canonicalize().map_err(|_| DATABASE)?;
    let mut history = open(&home)?;
    let tx = history.connection.transaction().map_err(|_| DATABASE)?;
    for table in TABLES.iter().rev() {
        if !replace
            && tx
                .query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|_| DATABASE)?
        {
            return Err(CONFLICT.into());
        }
        tx.execute(&format!("DELETE FROM {table}"), [])
            .map_err(|_| DATABASE)?;
    }
    for table in TABLES {
        if line()? != *table {
            return Err(INVALID.into());
        }
        restore_table(&tx, table, &mut line)?;
    }
    let mut checksum = String::new();
    input
        .take(66)
        .read_to_string(&mut checksum)
        .map_err(|_| INVALID)?;
    if checksum != format!("{:x}\n", digest.finalize()) {
        return Err(INVALID.into());
    }
    // Upload cursors belong to the previous history. Force rechecking session
    // content against the destination's detector settings on the next scan.
    tx.execute_batch("DELETE FROM sync_cursors; UPDATE sessions SET fingerprint='';")
        .map_err(|_| DATABASE)?;
    let mut plans = Vec::new();
    if let Some(target) = Target::open(&home.join(RULES), rules.is_some(), true)? {
        let before = target.read()?;
        if !replace && before.is_some() {
            return Err(CONFLICT.into());
        }
        plans.push((target, before, rules.map(String::into_bytes)));
    }
    hook_files::commit(&plans, || tx.commit().map_err(|_| DATABASE.into()))
}

fn restore_table(
    db: &Connection,
    table: &str,
    line: &mut impl FnMut() -> Result<String, String>,
) -> Result<(), String> {
    let count = db
        .prepare(&format!("SELECT * FROM {table}"))
        .map_err(|_| DATABASE)?
        .column_count();
    let parameters = vec!["?"; count].join(",");
    let mut insert = db
        .prepare(&format!("INSERT INTO {table} VALUES({parameters})"))
        .map_err(|_| DATABASE)?;
    loop {
        let record = line()?;
        if record.is_empty() {
            return Ok(());
        }
        let cells: Vec<Option<Cell>> = serde_json::from_str(&record).map_err(|_| INVALID)?;
        if cells.len() != count {
            return Err(INVALID.into());
        }
        let values = cells.into_iter().map(|cell| match cell {
            Some(Cell::Integer(n)) => Value::Integer(n),
            Some(Cell::Text(text)) => Value::Text(text),
            None => Value::Null,
        });
        insert
            .execute(params_from_iter(values))
            .map_err(|_| INVALID)?;
    }
}
