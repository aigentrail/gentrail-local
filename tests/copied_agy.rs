//! A conversation of Antigravity can hold the steps of another one: a fork, or the
//! same conversation in the folder of another app. The scan counts each step once.
use gentrail_local::report::Report;
use gentrail_local::{scan, scope::Scope};
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const CLI: &str = "antigravity-cli";
const DONE: u64 = 3;
const RUNNING: u64 = 2;
const FAILED: u64 = 7;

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
    [
        varint(field << 3 | 2),
        varint(value.len() as u64),
        value.to_vec(),
    ]
    .concat()
}

fn step(kind: u64, status: u64, second: u64, metadata: &[u8], body: &[u8]) -> Vec<u8> {
    let time = [number(1, 1_777_600_000 + second), number(2, 250_000_000)].concat();
    let metadata = [bytes(1, &time), metadata.to_vec()].concat();
    let start = [number(1, kind), number(4, status), bytes(5, &metadata)].concat();
    [start, body.to_vec()].concat()
}

fn call(id: &str) -> Vec<u8> {
    [bytes(1, id.as_bytes()), bytes(2, b"tool"), bytes(3, b"{}")].concat()
}

fn ask(second: u64) -> Vec<u8> {
    step(14, DONE, second, &[], &bytes(19, &bytes(2, b"a request")))
}

fn plan(second: u64, id: &str) -> Vec<u8> {
    step(15, DONE, second, &[], &bytes(20, &bytes(7, &call(id))))
}

fn run(second: u64, id: &str, status: u64) -> Vec<u8> {
    let result = bytes(140, &bytes(1, b"ok"));
    step(132, status, second, &bytes(4, &call(id)), &result)
}

/// One request with one call.
fn turn(second: u64, id: &str) -> Vec<Vec<u8>> {
    vec![ask(second), plan(second + 1, id), run(second + 2, id, DONE)]
}

fn write(home: &Path, app: &str, name: &str, steps: &[Vec<u8>]) -> TestResult {
    let folder = home.join(".gemini").join(app).join("conversations");
    fs::create_dir_all(&folder)?;
    let mut database = rusqlite::Connection::open(folder.join(format!("{name}.db")))?;
    let transaction = database.transaction()?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_payload BLOB NOT NULL);
         DELETE FROM steps;",
    )?;
    for (index, step) in steps.iter().enumerate() {
        transaction.execute(
            "INSERT INTO steps VALUES (?1, ?2)",
            rusqlite::params![index as i64, step],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

/// Scans without and with the local store, which have to agree.
fn report(home: &Path) -> Result<Report, Box<dyn std::error::Error>> {
    let end = "2026-05-15T00:00:00Z".parse()?;
    let fresh = scan::scan(home, end)?;
    let cached = scan::scan_cached(home, end, &Scope::User)?;
    assert_eq!(cached.agy, fresh.agy);
    assert_eq!(cached.projects, fresh.projects);
    assert_eq!(cached.coverage, fresh.coverage);
    let analyzed = scan::analyze(home, end, &Scope::User)?.report;
    assert_eq!(analyzed.agy.tool_calls, fresh.agy.tool_calls);
    assert_eq!(analyzed.projects, fresh.projects);
    Ok(fresh)
}

/// The requests, the calls and the failed ones.
fn totals(home: &Path) -> Result<[u64; 3], Box<dyn std::error::Error>> {
    let report = report(home)?;
    assert_eq!(report.coverage.unmatched_tool_results, 0);
    let counts = report.agy;
    let calls = report.projects.values().map(|project| project.tool_calls);
    assert_eq!(calls.sum::<u64>(), counts.tool_calls);
    Ok([counts.tasks, counts.tool_calls, counts.failed_tool_calls])
}

#[test]
fn a_fork_counts_only_its_own_steps() -> TestResult {
    let home = tempfile::tempdir()?;
    let shared = [turn(0, "a"), turn(10, "b")].concat();
    write(home.path(), CLI, "one", &shared)?;
    assert_eq!(totals(home.path())?, [2, 2, 0]);
    // The fork appears between two scans, and both go on.
    let fork = [shared.clone(), turn(20, "c")].concat();
    write(home.path(), CLI, "two", &fork)?;
    assert_eq!(totals(home.path())?, [3, 3, 0]);
    write(
        home.path(),
        CLI,
        "one",
        &[shared.clone(), turn(30, "d")].concat(),
    )?;
    assert_eq!(totals(home.path())?, [4, 4, 0]);
    write(home.path(), CLI, "two", &[fork, turn(40, "e")].concat())?;
    assert_eq!(totals(home.path())?, [5, 5, 0]);
    // The other file has to count the steps then.
    fs::remove_file(
        home.path()
            .join(".gemini/antigravity-cli/conversations/one.db"),
    )?;
    assert_eq!(totals(home.path())?, [4, 4, 0]);
    Ok(())
}

#[test]
fn the_same_conversation_in_two_apps_counts_once() -> TestResult {
    let home = tempfile::tempdir()?;
    let steps = [turn(0, "a"), turn(10, "b")].concat();
    for app in [CLI, "antigravity", "antigravity-ide"] {
        write(home.path(), app, "same", &steps)?;
    }
    assert_eq!(totals(home.path())?, [2, 2, 0]);
    Ok(())
}

#[test]
fn other_conversations_are_no_copies() -> TestResult {
    let home = tempfile::tempdir()?;
    // The same calls at another time, and other calls at the same time.
    write(home.path(), CLI, "one", &turn(0, "a"))?;
    write(home.path(), CLI, "two", &turn(5, "a"))?;
    write(home.path(), CLI, "three", &turn(0, "b")[1..])?;
    assert_eq!(totals(home.path())?, [2, 3, 0]);
    Ok(())
}

#[test]
fn a_call_that_was_open_at_the_fork_counts_once_in_antigravity() -> TestResult {
    let home = tempfile::tempdir()?;
    let shared = vec![ask(0), plan(1, "a")];
    let with = |second, status| [shared.clone(), vec![run(second, "a", status)]].concat();
    write(home.path(), CLI, "one", &with(2, DONE))?;
    write(home.path(), CLI, "two", &with(9, FAILED))?;
    assert_eq!(totals(home.path())?, [1, 1, 0]);
    // The file that has the result counts the call.
    write(home.path(), CLI, "one", &with(2, RUNNING))?;
    assert_eq!(totals(home.path())?, [1, 1, 1]);
    Ok(())
}

#[test]
fn a_conversation_that_is_not_counted_owns_no_step() -> TestResult {
    let home = tempfile::tempdir()?;
    let steps = [turn(0, "a"), turn(10, "b")].concat();
    write(home.path(), CLI, "one", &steps)?;
    write(home.path(), CLI, "two", &[steps, turn(20, "c")].concat())?;
    assert_eq!(totals(home.path())?, [3, 3, 0]);
    // Two steps in the same place.
    let path = home
        .path()
        .join(".gemini")
        .join(CLI)
        .join("conversations/one.db");
    rusqlite::Connection::open(path)?.execute_batch(
        "CREATE TABLE copy AS SELECT * FROM steps;
         INSERT INTO copy SELECT * FROM steps WHERE idx = 5;
         DROP TABLE steps;
         ALTER TABLE copy RENAME TO steps;",
    )?;
    assert_eq!(totals(home.path())?, [3, 3, 0]);
    Ok(())
}

#[test]
fn a_text_that_is_not_utf_8_leaves_out_no_call() -> TestResult {
    let home = tempfile::tempdir()?;
    let result = bytes(140, &bytes(2, &bytes(1, b"caf\xc3")));
    let bad = step(132, FAILED, 12, &bytes(4, &call("b")), &result);
    let steps = [turn(0, "a"), vec![ask(10), plan(11, "b"), bad]].concat();
    write(home.path(), CLI, "one", &steps)?;
    write(home.path(), CLI, "two", &[steps, turn(20, "c")].concat())?;
    assert_eq!(totals(home.path())?, [3, 3, 1]);
    assert_eq!(report(home.path())?.coverage.invalid_records, 1);
    Ok(())
}

#[test]
fn a_copied_result_that_is_written_again_adds_no_call() -> TestResult {
    let home = tempfile::tempdir()?;
    let steps = [turn(0, "a"), turn(10, "b")].concat();
    write(home.path(), CLI, "one", &steps)?;
    write(
        home.path(),
        CLI,
        "two",
        &[steps, vec![run(90, "b", DONE)]].concat(),
    )?;
    assert_eq!(totals(home.path())?, [2, 2, 0]);
    Ok(())
}

#[test]
fn a_result_that_is_written_again_adds_no_call() -> TestResult {
    let home = tempfile::tempdir()?;
    let mut steps = [turn(0, "a"), turn(10, "b")].concat();
    write(home.path(), CLI, "one", &steps)?;
    assert_eq!(totals(home.path())?, [2, 2, 0]);
    // The next scan goes on after the last step it has.
    steps.push(run(13, "b", DONE));
    write(home.path(), CLI, "one", &steps)?;
    assert_eq!(totals(home.path())?, [2, 2, 0]);
    // An import keeps a failure too.
    steps.extend([run(14, "b", FAILED), run(15, "b", FAILED), plan(16, "a")]);
    write(home.path(), CLI, "one", &steps)?;
    assert_eq!(totals(home.path())?, [2, 2, 1]);
    Ok(())
}
