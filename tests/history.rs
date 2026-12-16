use gentrail_local::{history::History, scan, scope::Scope};
use rusqlite::Connection;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const END: &str = "2026-02-01T00:00:00Z";

fn install(home: &Path, relative: &str, contents: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().ok_or("fixture parent")?)?;
    fs::write(path, contents)?;
    Ok(())
}

#[test]
fn all_agents_cache_normalized_history_without_source_strings() -> TestResult {
    let home = tempfile::tempdir()?;
    for (path, contents) in [
        (
            ".claude/projects/p/session.jsonl",
            &include_bytes!("fixtures/claude.jsonl")[..],
        ),
        (
            ".codex/sessions/session.jsonl",
            &include_bytes!("fixtures/codex.jsonl")[..],
        ),
        (
            ".pi/agent/sessions/session.jsonl",
            &include_bytes!("fixtures/pi.jsonl")[..],
        ),
        (
            ".omp/agent/sessions/session.jsonl",
            &include_bytes!("fixtures/omp.jsonl")[..],
        ),
        (
            ".gemini/antigravity-cli/conversations/session.jsonl",
            &include_bytes!("fixtures/agy.jsonl")[..],
        ),
    ] {
        install(home.path(), path, contents)?;
    }
    let expected = scan::scan(home.path(), END.parse()?)?;
    let first = scan::scan_cached(home.path(), END.parse()?, &Scope::User)?;
    assert_eq!(first, expected);
    let history = History::open(home.path())?;
    let initial = history.pending("cloud")?;
    assert_eq!(initial.sessions.len(), 5);
    assert!(initial.sessions.iter().all(|s| !s.events.is_empty()));
    let revision = initial.through_revision;
    let exported = serde_json::to_vec(&initial)?;
    drop(history);
    assert_eq!(
        scan::scan_cached(home.path(), END.parse()?, &Scope::User)?,
        first
    );
    // Advancing the window must query stored timestamps, not reparse the source.
    let later = scan::scan_cached(home.path(), "2026-02-01T00:00:01Z".parse()?, &Scope::User)?;
    assert_eq!(later.claude, first.claude);
    assert_eq!(
        History::open(home.path())?
            .pending("cloud")?
            .through_revision,
        revision
    );
    let expired = scan::scan_cached(home.path(), "2027-02-01T00:00:00Z".parse()?, &Scope::User)?;
    assert_eq!(expired.claude.tool_calls, 0);
    assert_eq!(expired.pi.tool_calls, 0);
    let mut bytes = fs::read(home.path().join(".gentrail/history.db"))?;
    bytes.extend(exported);
    for private in [
        "synthetic-private",
        "private-prompt",
        "jane@example.com",
        "rm -rf",
        "session.jsonl",
        ".claude/projects",
        home.path().to_str().ok_or("fixture path")?,
    ] {
        assert!(
            !bytes
                .windows(private.len())
                .any(|window| window == private.as_bytes()),
            "history leaked source text"
        );
    }
    Ok(())
}

#[test]
fn changed_files_replace_records_and_targets_advance_independently() -> TestResult {
    let home = tempfile::tempdir()?;
    let relative = ".claude/projects/p/session.jsonl";
    let entry = b"{\"type\":\"user\",\"timestamp\":\"2026-01-10T00:00:00Z\",\"message\":{\"content\":\"Bearer credentials-canary-never-persist sk-test-secret\"}}\n";
    install(home.path(), relative, entry)?;
    let first = scan::scan_cached(home.path(), END.parse()?, &Scope::User)?;
    assert_eq!(first.claude.tasks, 1);
    let mut history = History::open(home.path())?;
    let batch = history.pending("cloud")?;
    history.acknowledge("cloud", &batch)?;
    assert!(history.pending("cloud")?.sessions.is_empty());
    assert_eq!(history.pending("self-hosted")?.sessions.len(), 1);
    drop(history);
    fs::OpenOptions::new()
        .append(true)
        .open(home.path().join(relative))?
        .write_all(entry)?;
    assert_eq!(
        scan::scan_cached(home.path(), END.parse()?, &Scope::User)?
            .claude
            .tasks,
        2
    );
    let mut history = History::open(home.path())?;
    let changed = history.pending("cloud")?;
    assert_eq!(changed.sessions.len(), 1);
    assert!(changed.through_revision > batch.through_revision);
    assert_eq!(
        changed.sessions[0].session_key,
        batch.sessions[0].session_key
    );
    assert_eq!(
        changed.sessions[0]
            .events
            .iter()
            .map(|e| e.counts.tasks)
            .sum::<u64>(),
        2
    );
    assert!(history.acknowledge("cloud", &batch).is_err());
    history.acknowledge("cloud", &changed)?;
    drop(history);
    // Truncation and same-sized edits must invalidate the file fingerprint.
    fs::write(home.path().join(relative), entry)?;
    scan::scan_cached(home.path(), END.parse()?, &Scope::User)?;
    let revision = History::open(home.path())?
        .pending("cloud")?
        .through_revision;
    let file = fs::OpenOptions::new()
        .write(true)
        .open(home.path().join(relative))?;
    file.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2))?;
    scan::scan_cached(home.path(), END.parse()?, &Scope::User)?;
    assert!(
        History::open(home.path())?
            .pending("cloud")?
            .through_revision
            > revision
    );
    let db = fs::read(home.path().join(".gentrail/history.db"))?;
    assert!(
        !db.windows(b"credentials-canary".len())
            .any(|w| w == b"credentials-canary")
    );
    Ok(())
}

#[test]
fn history_exports_are_local_durable_and_do_not_acknowledge_failures_or_dry_runs() -> TestResult {
    let home = tempfile::tempdir()?;
    install(
        home.path(),
        ".pi/agent/sessions/session.jsonl",
        include_bytes!("fixtures/pi.jsonl"),
    )?;
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gentrail"))
            .args(["connect", "--home"])
            .arg(home.path())
            .args(["--as-of", END, "--history-target", "cloud"])
            .args(extra)
            .current_dir(home.path())
            .output()
    };
    let dry = run(&["--dry-run", "--output", "dry.json"])?;
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert_eq!(
        History::open(home.path())?.pending("cloud")?.sessions.len(),
        1
    );
    assert!(!run(&["--output", "dry.json"])?.status.success());
    assert_eq!(
        History::open(home.path())?.pending("cloud")?.sessions.len(),
        1
    );
    assert!(
        !run(&["--endpoint", "https://example.invalid/upload"])?
            .status
            .success()
    );
    let mut no_space = [];
    assert!(
        gentrail_local::connect::export_history(
            home.path(),
            "cloud",
            gentrail_local::connect::Options {
                output: Some(home.path().join("failed-preview.json")),
                ..Default::default()
            },
            &mut gentrail_local::connect::Console {
                input: &mut std::io::Cursor::new(""),
                preview: &mut std::io::Cursor::new(&mut no_space[..]),
                notice: &mut Vec::new(),
            }
        )
        .is_err()
    );
    assert_eq!(
        History::open(home.path())?.pending("cloud")?.sessions.len(),
        1
    );
    let result = run(&["--output", "batch.json"])?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(home.path().join("batch.json"))?, result.stdout);
    assert!(
        History::open(home.path())?
            .pending("cloud")?
            .sessions
            .is_empty()
    );
    let second = run(&["--output", "empty.json"])?;
    let body: Value = serde_json::from_slice(&second.stdout)?;
    assert_eq!(body["sessions"], serde_json::json!([]));
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_files_reject_symlinks_hardlinks_busy_and_unknown_schemas() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let home = tempfile::tempdir()?;
    let history = History::open(home.path())?;
    let path = home.path().join(".gentrail/history.db");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert!(History::open(home.path()).is_err());
    drop(history);
    let original = fs::read(&path)?;
    fs::rename(&path, home.path().join("original.db"))?;
    symlink(home.path().join("original.db"), &path)?;
    assert!(History::open(home.path()).is_err());
    fs::remove_file(&path)?;
    fs::hard_link(home.path().join("original.db"), &path)?;
    assert!(History::open(home.path()).is_err());
    fs::remove_file(&path)?;
    assert_eq!(fs::read(home.path().join("original.db"))?, original);
    let connection = Connection::open(&path)?;
    connection.execute_batch("PRAGMA user_version=99;")?;
    drop(connection);
    assert!(History::open(home.path()).is_err());
    let lock_path = home.path().join(".gentrail/history.lock");
    assert_eq!(
        fs::metadata(&lock_path)?.permissions().mode() & 0o777,
        0o600
    );
    fs::remove_file(&path)?;
    fs::remove_file(&lock_path)?;
    fs::remove_dir(home.path().join(".gentrail"))?;
    symlink(home.path(), home.path().join(".gentrail"))?;
    assert!(History::open(home.path()).is_err());
    Ok(())
}

#[test]
fn native_antigravity_sqlite_is_cached_and_scope_caches_never_mix() -> TestResult {
    let home = tempfile::tempdir()?;
    let root = home.path().join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&root)?;
    let database = Connection::open(root.join("session.db"))?;
    database.execute_batch(include_str!("fixtures/agy.sql"))?;
    drop(database);
    let end = "2026-05-31T00:00:00Z".parse()?;
    let expected = scan::scan(home.path(), end)?;
    assert_eq!(scan::scan_cached(home.path(), end, &Scope::User)?, expected);
    assert_eq!(scan::scan_cached(home.path(), end, &Scope::User)?, expected);
    let scoped = scan::scan_cached(home.path(), end, &Scope::Dir(home.path().to_owned()))?;
    assert_eq!(scoped.agy.tool_calls, 0);
    assert_eq!(
        History::open(home.path())?.pending("cloud")?.sessions.len(),
        1
    );
    Ok(())
}

#[test]
fn restricted_scope_cache_cannot_widen_results_or_duplicate_exports() -> TestResult {
    let home = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    for (file, cwd) in [("inside", home.path()), ("outside", outside.path())] {
        let entry = serde_json::json!({"type":"user","timestamp":"2026-01-10T00:00:00Z",
            "cwd":cwd,"message":{"content":"private scope marker"}});
        install(
            home.path(),
            &format!(".claude/projects/p/{file}.jsonl"),
            &serde_json::to_vec(&entry)?,
        )?;
    }
    let user = scan::scan_cached(home.path(), END.parse()?, &Scope::User)?;
    let scope = Scope::Dir(home.path().to_owned());
    let scoped = scan::scan_cached(home.path(), END.parse()?, &scope)?;
    assert_eq!(user.claude.tasks, 2);
    assert_eq!(scoped.claude.tasks, 1);
    assert_eq!(
        scan::scan_cached(home.path(), END.parse()?, &scope)?,
        scoped
    );
    assert_eq!(
        History::open(home.path())?.pending("cloud")?.sessions.len(),
        2
    );
    Ok(())
}
