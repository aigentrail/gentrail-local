//! The tokens that Antigravity keeps in a table of their own. A scan has to count the
//! same calls of the model as a history import.
use engine::{agy::AgyImportUsage, agy_database::extract_session_from_db};
use gentrail_local::report::{ProjectMetrics, Report};
use gentrail_local::{scan, scope::Scope};
use rusqlite::{Connection, params};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const CLI: &str = "antigravity-cli";
const START: u64 = 1_777_600_000;
const END: &str = "2026-05-15T00:00:00Z";
/// 1,000 new tokens, 200 written ones and 10,800 from the cache.
const CALL: [u64; 3] = [1_000, 200, 10_800];
const MODEL: &str = "gemini-2.5-flash";
/// The price of one such call: 1,000 x 0.3 + 200 x 2.5 + 10,800 x 0.03.
const CALL_MICROS: u64 = 1_124;

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value > 127 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

fn number(field: u64, value: u64) -> Vec<u8> {
    [varint(field << 3), varint(value)].concat()
}

fn bytes(field: u64, value: &[u8]) -> Vec<u8> {
    let length = varint(value.len() as u64);
    [varint(field << 3 | 2), length, value.to_vec()].concat()
}

/// A step at a time in seconds and nanoseconds after `START`.
fn step(kind: u64, (second, nanos): (u64, u64), id: &str, body: &[u8]) -> Vec<u8> {
    let time = [number(1, START.wrapping_add(second)), number(2, nanos)].concat();
    let metadata = [bytes(1, &time), bytes(12, id.as_bytes())].concat();
    let start = [number(1, kind), number(4, 3), bytes(5, &metadata)].concat();
    [start, body.to_vec()].concat()
}

fn ask(second: u64) -> Vec<u8> {
    let request = bytes(19, &bytes(2, b"a request"));
    step(14, (second, 250_000_000), "", &request)
}

fn answer_at(time: (u64, u64), id: &str) -> Vec<u8> {
    step(15, time, id, &bytes(20, &bytes(1, b"done")))
}

fn answer(second: u64, id: &str) -> Vec<u8> {
    answer_at((second, 250_000_000), id)
}

fn tokens(id: &str, [input, output, cached]: [u64; 3]) -> Vec<u8> {
    let usage = [number(2, input), number(3, output), number(5, cached)].concat();
    let response = [bytes(4, &usage), bytes(19, MODEL.as_bytes())].concat();
    [bytes(1, &response), bytes(4, id.as_bytes())].concat()
}

/// Rows with the tokens of one call for each ID.
fn rows(ids: &[&str]) -> Vec<Vec<u8>> {
    ids.iter().map(|id| tokens(id, CALL)).collect()
}

fn path(home: &Path, app: &str, name: &str) -> PathBuf {
    let folder = home.join(".gemini").join(app).join("conversations");
    folder.join(format!("{name}.db"))
}

fn write(home: &Path, app: &str, name: &str, steps: &[Vec<u8>], usage: &[Vec<u8>]) -> Result {
    let path = path(home, app, name);
    fs::create_dir_all(path.parent().ok_or("no folder")?)?;
    let mut database = Connection::open(&path)?;
    let transaction = database.transaction()?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_payload BLOB);
         CREATE TABLE IF NOT EXISTS gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
         DELETE FROM steps;
         DELETE FROM gen_metadata;",
    )?;
    for (sql, blobs) in [
        ("INSERT INTO steps VALUES (?1, ?2)", steps),
        ("INSERT INTO gen_metadata VALUES (?1, ?2)", usage),
    ] {
        for (index, blob) in blobs.iter().enumerate() {
            transaction.execute(sql, params![index as i64, blob])?;
        }
    }
    transaction.commit()?;
    drop(database);
    // Each change needs a time of its own, because the size often stays the same.
    static CHANGES: AtomicU64 = AtomicU64::new(START + 1_000);
    touch(&path, CHANGES.fetch_add(1, Ordering::Relaxed))
}

/// Sets when the file changed, which is also what tells the scan that it did.
fn touch(path: &Path, second: u64) -> Result {
    let file = fs::File::options().write(true).open(path)?;
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(second);
    Ok(file.set_modified(time)?)
}

/// Scans without the local store, with one that is new, and with the one that earlier
/// scans of this home left. All of them have to agree.
fn scanned(home: &Path) -> Result<Report> {
    let end = END.parse()?;
    let fresh = scan::scan(home, end)?;
    let cached = scan::scan_cached(home, end, &Scope::User)?;
    let analyzed = scan::analyze(home, end, &Scope::User)?.report;
    fs::rename(home.join(".gentrail"), home.join("kept"))?;
    let first = scan::analyze(home, end, &Scope::User)?.report;
    fs::remove_dir_all(home.join(".gentrail"))?;
    fs::rename(home.join("kept"), home.join(".gentrail"))?;
    assert_eq!(cached.coverage, fresh.coverage);
    for other in [cached, analyzed, first] {
        assert_eq!(other.projects, fresh.projects);
        assert_eq!(other.agy.tasks, fresh.agy.tasks);
    }
    Ok(fresh)
}

fn totals(report: &Report) -> ProjectMetrics {
    let mut total = ProjectMetrics::default();
    for project in report.projects.values() {
        total.merge(project);
    }
    total
}

/// The calls that the scan counted, given that each has the tokens of `CALL`, and
/// whether it says that some are missing.
fn calls(home: &Path) -> Result<(u64, bool)> {
    let total = totals(&scanned(home)?);
    let calls = total.output_tokens / CALL[1];
    assert_eq!(total.input_tokens, calls * CALL[0]);
    assert_eq!(total.output_tokens, calls * CALL[1]);
    assert_eq!(total.cache_read_tokens, calls * CALL[2]);
    assert_eq!(total.estimated_cost_micros, calls * CALL_MICROS);
    Ok((calls, total.sessions_without_usage > 0))
}

// Regression: only a history import read the tokens of Antigravity, so a scan showed
// no tokens and no cost for it.
#[test]
fn a_scan_counts_the_tokens_that_an_import_sends() -> Result {
    let home = tempfile::tempdir()?;
    let home = home.path();
    let mut steps = vec![ask(0), answer(1, "a")];
    let mut usage = rows(&["a"]);
    write(home, CLI, "one", &steps, &usage)?;
    assert_eq!(calls(home)?, (1, false));
    // The next scan goes on after the last step that it has.
    steps.extend([ask(10), answer(11, "b")]);
    usage.extend(rows(&["b"]));
    // The same call again, one that no step names, and one without an ID.
    usage.extend(rows(&["b", "unknown", ""]));
    write(home, CLI, "one", &steps, &usage)?;
    let report = scanned(home)?;
    assert_eq!(report.agy.tasks, 2);
    assert_eq!(calls(home)?, (4, false));

    let path = path(home, CLI, "one");
    let mut sent = extract_session_from_db(&path, 1, true, "agy")?.usage_records;
    assert_eq!(sent.len(), 5);
    // The web app counts the records of one time with the same counts once.
    sent.retain(|call| call.record_key != "gen:b#2");
    assert_eq!(sent.len(), 4);
    let sum = |count: fn(&AgyImportUsage) -> i64| sent.iter().map(count).sum::<i64>() as u64;
    let total = totals(&report);
    assert_eq!(total.input_tokens, sum(|call| call.input_tokens));
    assert_eq!(total.output_tokens, sum(|call| call.output_tokens));
    assert_eq!(total.cache_read_tokens, sum(|call| call.cache_read_tokens));
    assert_eq!(total.models, [MODEL.to_owned()].into());
    // The session ends with its last step, not with the time of the file.
    assert_eq!(total.duration_ms, 11_000);
    Ok(())
}

// Regression: a scan that only goes on after the last step must see that the table
// with the tokens changed.
#[test]
fn tokens_that_come_or_change_after_their_step_count() -> Result {
    let home = tempfile::tempdir()?;
    let home = home.path();
    let steps = [ask(0), answer(1, "a"), ask(2), answer(3, "b")];
    write(home, CLI, "one", &steps, &[])?;
    assert_eq!(calls(home)?, (0, true));
    let path = path(home, CLI, "one");
    let change = |sql: &str, blob: Option<Vec<u8>>, second| -> Result {
        Connection::open(&path)?.execute(sql, [blob])?;
        touch(&path, START + second)
    };
    const INSERT: &str = "INSERT INTO gen_metadata (data) VALUES (?1)";
    change(INSERT, Some(tokens("a", CALL)), 2_000)?;
    assert_eq!(calls(home)?, (1, true));
    change(INSERT, None, 2_001)?;
    assert_eq!(calls(home)?, (1, true));
    let update = "UPDATE gen_metadata SET data = ?1 WHERE data IS NULL";
    change(update, Some(tokens("b", CALL)), 2_002)?;
    assert_eq!(calls(home)?, (2, false));
    // The counts of a call that still ran.
    let update = "UPDATE gen_metadata SET data = ?1 WHERE idx = 2";
    change(update, Some(tokens("b", CALL.map(|n| n * 3))), 2_003)?;
    assert_eq!(calls(home)?, (4, false));
    let remove = "DELETE FROM gen_metadata WHERE idx = 1 OR data IS ?1";
    change(remove, None, 2_004)?;
    assert_eq!(calls(home)?, (3, true));
    // The database itself stays as it is, and only its log has the row.
    let log = Connection::open(&path)?;
    log.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")?;
    log.execute(INSERT, [tokens("a", CALL)])?;
    assert_eq!(calls(home)?, (4, false));
    drop(log);
    // The file starts again with other steps, or with fewer.
    write(home, CLI, "one", &[ask(20), answer(21, "c")], &rows(&["c"]))?;
    assert_eq!(calls(home)?, (1, false));
    write(home, CLI, "one", &[ask(20)], &[])?;
    assert_eq!(calls(home)?, (0, true));
    Ok(())
}

// Regression: missing tokens must not look like zero, and a sum without them must
// not look complete.
#[test]
fn a_sum_says_when_tokens_are_missing() -> Result {
    let home = tempfile::tempdir()?;
    let home = home.path();
    let steps = [ask(0), answer(1, "a"), ask(2), answer(3, "b")];
    let good = tokens("a", CALL);
    let empty = tokens("b", [0, 0, 0]);
    for second in [None, Some(empty), Some(b"\xff\xff\xff".to_vec())] {
        let usage: Vec<_> = [good.clone()].into_iter().chain(second).collect();
        write(home, CLI, "one", &steps, &usage)?;
        assert_eq!(calls(home)?, (1, true));
        let usage = scanned(home)?.usage();
        assert!(usage.tokens_text().ends_with('+'));
        assert!(usage.cost_text().ends_with('+'));
    }
    // Answers without an ID, of which one has no row.
    let steps = [ask(0), answer(1, ""), ask(2), answer(3, "")];
    write(home, CLI, "one", &steps, &rows(&[""]))?;
    assert_eq!(calls(home)?, (1, true));
    write(home, CLI, "one", &steps, &rows(&["", ""]))?;
    assert_eq!(calls(home)?, (2, false));
    // One of two such answers is too old for the report, and the row can be its.
    let steps = [answer(0_u64.wrapping_sub(40 * 86_400), ""), answer(3, "")];
    write(home, CLI, "one", &steps, &rows(&[""]))?;
    assert_eq!(calls(home)?, (1, true));
    // Only a tool names the second call.
    let tool = step(21, (4, 250_000_000), "b", &[]);
    write(
        home,
        CLI,
        "one",
        &[ask(0), answer(1, "a"), tool],
        &rows(&["a"]),
    )?;
    assert_eq!(calls(home)?, (1, true));

    let path = path(home, CLI, "one");
    Connection::open(&path)?.execute_batch(
        "DROP TABLE gen_metadata; CREATE TABLE gen_metadata (idx INTEGER, other BLOB);",
    )?;
    touch(&path, START + 3_000)?;
    let usage = scanned(home)?.usage();
    assert_eq!(usage.tokens_text(), "unknown");
    assert_eq!(usage.cost_text(), "unknown");
    Connection::open(&path)?.execute_batch("DROP TABLE gen_metadata;")?;
    touch(&path, START + 3_001)?;
    assert_eq!(scanned(home)?.usage().tokens_text(), "unknown");
    Ok(())
}

// Regression: a fork has the rows of its original too.
#[test]
fn a_copied_call_counts_once() -> Result {
    let home = tempfile::tempdir()?;
    let home = home.path();
    let shared = [ask(0), answer(1, "a"), ask(10), answer(11, "b")];
    write(home, CLI, "one", &shared, &rows(&["a", "b"]))?;
    assert_eq!(calls(home)?, (2, false));
    // The fork appears between two scans, and gives the calls other IDs.
    let copied = [ask(0), answer(1, "x"), ask(10), answer(11, "y")];
    write(home, CLI, "two", &copied, &rows(&["x", "y"]))?;
    assert_eq!(calls(home)?, (2, false));
    let fork = [&copied[..], &[ask(20), answer(21, "c")]].concat();
    write(home, CLI, "two", &fork, &rows(&["x", "y", "c"]))?;
    write(home, "antigravity", "one", &shared, &rows(&["a", "b"]))?;
    assert_eq!(calls(home)?, (3, false));
    fs::remove_file(path(home, CLI, "one"))?;
    fs::remove_file(path(home, "antigravity", "one"))?;
    assert_eq!(calls(home)?, (3, false));
    Ok(())
}

// Regression: two calls that are only alike must both count.
#[test]
fn calls_without_an_exact_time_or_all_counts_are_no_copies() -> Result {
    let shared = ask(0);
    for (time, id, counts, expected) in [
        ((1, 250_000_000), "a", CALL, 1),
        ((1, 0), "a", CALL, 2),
        ((1, 250_000_000), "unknown", CALL, 2),
        ((1, 250_000_000), "a", [1_000, 0, 10_800], 2),
        ((1, 250_000_000), "a", [0, 200, 0], 2),
    ] {
        let home = tempfile::tempdir()?;
        for name in ["one", "two"] {
            let steps = [shared.clone(), answer_at(time, "a")];
            write(home.path(), CLI, name, &steps, &[tokens(id, counts)])?;
        }
        let total = totals(&scanned(home.path())?);
        let all = |count| count * expected;
        assert_eq!(
            total.input_tokens,
            all(counts[0]),
            "{time:?} {id} {counts:?}"
        );
        assert_eq!(total.output_tokens, all(counts[1]));
        assert_eq!(total.cache_read_tokens, all(counts[2]));
    }
    // The same time without a step in common.
    let home = tempfile::tempdir()?;
    for name in ["one", "two"] {
        let step = step(
            if name == "one" { 14 } else { 15 },
            (1, 250_000_000),
            "a",
            &[],
        );
        write(home.path(), CLI, name, &[step], &rows(&["a"]))?;
    }
    assert_eq!(calls(home.path())?.0, 2);
    Ok(())
}

// Regression: the tokens belong to the day of their call, not to the last change of
// the file. That one stands for the time only if nothing else says when.
#[test]
fn only_calls_in_the_report_window_count() -> Result {
    let home = tempfile::tempdir()?;
    let home = home.path();
    let end: chrono::DateTime<chrono::Utc> = END.parse()?;
    // 40 days before the end.
    let second = end.timestamp() as u64 - 40 * 86_400;
    let old = answer(second.wrapping_sub(START), "old");
    let steps = [old.clone(), ask(0), answer(1, "a")];
    write(home, CLI, "one", &steps, &rows(&["old", "a"]))?;
    assert_eq!(calls(home)?, (1, false));
    // Without tokens, an old answer is not missing in this window.
    write(home, CLI, "one", &steps, &rows(&["a"]))?;
    assert_eq!(calls(home)?, (1, false));
    // All steps are old, and only the file says when the second call was.
    write(home, CLI, "one", &[old], &rows(&["old", "unknown"]))?;
    let report = scanned(home)?;
    assert_eq!(calls(home)?, (1, false));
    assert_eq!((totals(&report).sessions, report.agy.tasks), (1, 0));
    // Before the window, and after its end.
    touch(&path(home, CLI, "one"), second)?;
    assert_eq!(totals(&scanned(home)?).sessions, 0);
    write(
        home,
        CLI,
        "one",
        &[ask(0), answer(1, "a")],
        &rows(&["a", ""]),
    )?;
    touch(&path(home, CLI, "one"), end.timestamp() as u64 + 60)?;
    assert_eq!(calls(home)?, (1, true));
    Ok(())
}

// Regression: a model without a list price has tokens, and its cost is unknown.
#[test]
fn a_model_without_a_price_has_no_cost() -> Result {
    let home = tempfile::tempdir()?;
    let usage = [number(2, 5), number(3, 7)].concat();
    let response = [bytes(4, &usage), bytes(19, b"another-model")].concat();
    let row = [bytes(1, &response), bytes(4, b"a")].concat();
    write(home.path(), CLI, "one", &[ask(0), answer(1, "a")], &[row])?;
    let usage = scanned(home.path())?.usage();
    assert_eq!(usage.tokens_text(), "12");
    assert_eq!(usage.cost_text(), "unknown");
    Ok(())
}

// Regression: a table can have the row of a call twice.
#[test]
fn equal_rows_of_one_step_are_one_call() -> Result {
    let home = tempfile::tempdir()?;
    let other = tokens("a", CALL.map(|count| count * 2));
    for (usage, expected) in [
        (rows(&["a", "a"]), 1),
        // Other counts show that the time is not that of one call.
        ([rows(&["a", "a"]), vec![other]].concat(), 4),
        // The time of the file says nothing.
        (rows(&["a", "unknown", "unknown"]), 3),
    ] {
        write(home.path(), CLI, "one", &[ask(0), answer(1, "a")], &usage)?;
        write(home.path(), CLI, "two", &[ask(0), answer(1, "a")], &[])?;
        assert_eq!(calls(home.path())?.0, expected);
    }
    Ok(())
}
