mod support;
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
        Command::new(support::gentrail_bin())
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

#[test]
fn jsonl_incremental_tail_matches_full_scan_and_falls_back_on_rewrites() -> TestResult {
    let home = tempfile::tempdir()?;
    let relative = ".claude/projects/p/active.jsonl";
    let path = home.path().join(relative);
    let part1 = concat!(
        r#"{"timestamp":"2026-01-03T00:00:00Z","type":"user","message":{"content":"first canary-prompt-alpha"}}"#,
        "\n",
        r#"{"timestamp":"2026-01-03T00:00:01Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"command":"rm -rf /tmp/canary-path"}}]}}"#,
        "\n",
        r#"{"timestamp":"2026-01-03T00:00:02Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"c1","is_error":true,"content":"failed 1"}]}}"#,
        "\n",
        r#"{"timestamp":"2026-01-03T00:00:03Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"c2","name":"Bash","input":{"command":"rm -rf /tmp/canary-path"}}]}}"#,
        "\n",
        r#"{"timestamp":"2026-01-03T00:00:04Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"c2","is_error":true,"content":"failed 2"}]}}"#,
        "\n",
        r#"{"timestamp":"2026-01-03T00:00:05Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"c3","name":"Bash","input":{"command":"rm -rf /tmp/canary-path"}}]}}"#,
        "\n"
    );
    install(home.path(), relative, part1.as_bytes())?;
    let end = END.parse()?;
    let first = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(first, scan::scan(home.path(), end)?);
    assert_eq!(first.claude.tool_calls, 3);
    assert_eq!(first.claude.retry_loops, 0);
    assert_eq!(first.coverage.unresolved_tool_calls, 1);

    let rev1 = History::open(home.path())?
        .pending("cloud")?
        .through_revision;

    // Append resolution of pending call c3 (completes retry loop) plus PII output.
    let part2 = concat!(
        r#"{"timestamp":"2026-01-03T00:00:06Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"c3","is_error":true,"content":"jane@example.com failed 3"}]}}"#,
        "\n",
        r#"{"timestamp":"2026-01-03T00:00:07Z","type":"user","message":{"content":"second task"}}"#,
        "\n"
    );
    fs::OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(part2.as_bytes())?;
    let second = scan::scan_cached(home.path(), end, &Scope::User)?;
    let expected_second = scan::scan(home.path(), end)?;
    assert_eq!(second, expected_second);
    assert_eq!(second.claude.tasks, 2);
    assert_eq!(second.claude.retry_loops, 1);
    assert_eq!(second.claude.potential_pii_outputs, 1);
    assert_eq!(second.coverage.unresolved_tool_calls, 0);
    let rev2 = History::open(home.path())?
        .pending("cloud")?
        .through_revision;
    assert!(rev2 > rev1);

    // Same-inode rewrite with larger size but changed prefix must trigger full rescan.
    let rewritten = format!(
        "{}{}{}",
        r#"{"timestamp":"2026-01-04T00:00:00Z","type":"user","message":{"content":"rewritten task 1"}}"#,
        "\n",
        r#"{"timestamp":"2026-01-04T00:00:01Z","type":"user","message":{"content":"rewritten task 2 with extra padding to exceed previous file length completely"}}"#.repeat(12),
    );
    let rewritten = format!("{rewritten}\n");
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)?;
        f.write_all(rewritten.as_bytes())?;
    }
    let after_rewrite = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(after_rewrite, scan::scan(home.path(), end)?);

    // Atomic rename (new inode, larger size) must trigger full rescan.
    let replaced = format!(
        "{}\n{}\n",
        rewritten.trim_end(),
        r#"{"timestamp":"2026-01-04T00:00:02Z","type":"user","message":{"content":"replaced inode task"}}"#
    );
    let tmp = home.path().join(".claude/projects/p/active.tmp");
    fs::write(&tmp, replaced.as_bytes())?;
    fs::rename(&tmp, &path)?;
    let after_rename = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(after_rename, scan::scan(home.path(), end)?);

    // Corrupted / future-schema tail cursor must cleanly fall back without failing scan.
    let db_path = home.path().join(".gentrail/history.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute(
            "UPDATE tail_cursors SET payload = '{\"schema_version\":999}'",
            [],
        )?;
    }
    fs::OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(
            b"{\"timestamp\":\"2026-01-04T00:00:03Z\",\"type\":\"user\",\"message\":{\"content\":\"after schema mismatch\"}}\n",
        )?;
    let after_mismatch = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(after_mismatch, scan::scan(home.path(), end)?);

    // Verify zero canary/transcript text leaked into history.db (including tail_cursors).
    let db_bytes = fs::read(&db_path)?;
    for private in [
        "canary-prompt-alpha",
        "canary-path",
        "jane@example.com",
        "rm -rf",
    ] {
        assert!(
            !db_bytes
                .windows(private.len())
                .any(|w| w == private.as_bytes()),
            "tail cursor leaked private text: {private}"
        );
    }
    Ok(())
}

#[test]
fn sqlite_antigravity_incremental_tail_and_prefix_fallback() -> TestResult {
    let home = tempfile::tempdir()?;
    let root = home.path().join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&root)?;
    let db_path = root.join("session.db");
    let lines: Vec<&str> = include_str!("fixtures/agy.sql")
        .lines()
        .filter(|l| !l.starts_with("--") && !l.trim().is_empty())
        .collect();
    // Create table + steps 0..=1 (leaves synthetic-call-1 unresolved).
    let db = Connection::open(&db_path)?;
    db.execute_batch(&lines[..3].join("\n"))?;
    drop(db);

    let end = "2026-05-31T00:00:00Z".parse()?;
    let first = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(first, scan::scan(home.path(), end)?);
    assert_eq!(first.agy.tool_calls, 1);
    assert_eq!(first.coverage.unresolved_tool_calls, 1);

    // Append steps 2..=5 into the same SQLite DB (resolves call 1 + adds MCP/generic/PII).
    let db = Connection::open(&db_path)?;
    db.execute_batch(&lines[3..].join("\n"))?;
    drop(db);

    let second = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(second, scan::scan(home.path(), end)?);
    assert_eq!(second.agy.tool_calls, 3);
    assert_eq!(second.agy.failed_tool_calls, 1);
    assert_eq!(second.coverage.unresolved_tool_calls, 0);

    // In-place edit of earlier step idx=1 plus new step idx=6 must fall back to full rescan.
    let db = Connection::open(&db_path)?;
    db.execute(
        "UPDATE steps SET step_payload = (SELECT step_payload FROM steps WHERE idx = 5) WHERE idx = 1",
        [],
    )?;
    db.execute(
        "INSERT INTO steps(idx, step_payload) SELECT 6, step_payload FROM steps WHERE idx = 0",
        [],
    )?;
    drop(db);

    let after_edit = scan::scan_cached(home.path(), end, &Scope::User)?;
    assert_eq!(after_edit, scan::scan(home.path(), end)?);
    Ok(())
}
