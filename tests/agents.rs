mod support;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn install(home: &Path, relative: &str, data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().ok_or("missing fixture parent")?)?;
    fs::write(path, data)?;
    Ok(())
}

fn scan(home: &Path, end: &str) -> Result<(Value, Vec<u8>), Box<dyn std::error::Error>> {
    let output = Command::new(support::gentrail_bin())
        .arg("scan")
        .arg("--home")
        .arg(home)
        .args(["--as-of", end])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let value = serde_json::from_slice(&output.stdout)?;
    let text = String::from_utf8(output.stdout.clone())?;
    for private in [
        "synthetic-private",
        "private-prompt",
        "jane@example.com",
        "private@example.com",
        "synthetic@example.com",
        "rm -rf",
        home.to_str().ok_or("non-UTF8 fixture path")?,
    ] {
        assert!(!text.contains(private), "report disclosed transcript data");
    }
    Ok((value, output.stdout))
}

#[test]
fn pi_and_omp_both_layouts_and_credential_exclusion() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    // Another session has other IDs. The same file twice would count once.
    for (root, id) in [(".pi/agent/sessions", "p"), (".config/pi/sessions", "q")] {
        let session = include_str!("fixtures/pi.jsonl");
        install(
            home.path(),
            &format!("{root}/project/session.jsonl"),
            session
                .replace(r#""message","id":"p"#, &format!(r#""message","id":"{id}"#))
                .as_bytes(),
        )?;
    }
    for (root, id) in [(".omp/agent/sessions", "o"), (".config/omp/sessions", "q")] {
        let session = include_str!("fixtures/omp.jsonl");
        install(
            home.path(),
            &format!("{root}/project/session.jsonl"),
            session
                .replace(r#""message","id":"o"#, &format!(r#""message","id":"{id}"#))
                .as_bytes(),
        )?;
    }
    for relative in [
        ".pi/agent/auth.json",
        ".omp/agent/auth.json",
        ".config/pi/auth.json",
        ".config/omp/credentials.json",
        ".pi/agent/sessions/auth.json",
        ".pi/agent/sessions/auth.jsonl",
        ".omp/agent/sessions/credentials.jsonl",
        ".config/pi/sessions/credentials/nested.jsonl",
        ".config/omp/sessions/auth/nested.jsonl",
    ] {
        install(home.path(), relative, b"invalid-credential-canary")?;
    }
    let (report, first) = scan(home.path(), "2026-02-01T00:00:00Z")?;
    let (_, second) = scan(home.path(), "2026-02-01T00:00:00Z")?;
    assert_eq!(first, second);
    assert_eq!(
        report["pi"],
        json!({"tasks":2,"tool_calls":6,"failed_tool_calls":6,
        "retry_loops":2,"repeated_tool_approaches":0,
        "risky_action_categories":{"file_removal":6},"risky_action_tools":{"shell":6},"pii_output_categories":{"email":4},"tool_approvals":null,
        "potentially_risky_actions":6,"potential_pii_outputs":4,
        "frustration":{"correction_turns":0,"repeated_prompts":0,"rapid_aborts":0,"tool_failure_streaks":2}})
    );
    assert_eq!(
        report["omp"],
        json!({"tasks":2,"tool_calls":2,"failed_tool_calls":0,
        "retry_loops":0,"repeated_tool_approaches":0,
        "risky_action_categories":{},"risky_action_tools":{},"pii_output_categories":{"email":2},"tool_approvals":null,
        "potentially_risky_actions":0,"potential_pii_outputs":2,
        "frustration":{"correction_turns":0,"repeated_prompts":0,"rapid_aborts":0,"tool_failure_streaks":0}})
    );
    assert_eq!(report["coverage"]["files"], 4);
    assert_eq!(report["coverage"]["missing_roots"], 10);
    assert_eq!(report["coverage"]["invalid_records"], 0);
    assert_eq!(report["coverage"]["unresolved_tool_calls"], 0);
    Ok(())
}

#[test]
fn agy_unknown_schema_and_unsafe_journal_are_not_silently_counted()
-> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let root = home.path().join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(root.join("attachments"))?;
    fs::write(root.join("attachments/ignored.db"), b"not-a-conversation")?;
    let database = root.join("unknown.sqlite");
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch("CREATE TABLE unrelated (value TEXT);")?;
    drop(connection);
    let (report, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(report["coverage"]["unsupported_files"], 1);
    fs::remove_file(database)?;
    let database = root.join("session.sqlite3");
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch(include_str!("fixtures/agy.sql"))?;
    drop(connection);
    fs::write(
        root.join("session.sqlite3-journal"),
        b"possibly-hot-journal",
    )?;
    let (report, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(report["coverage"]["unsupported_files"], 1);
    assert_eq!(report["agy"]["tool_calls"], 0);
    fs::remove_file(root.join("session.sqlite3-journal"))?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            root.join("credentials.json"),
            root.join("session.sqlite3-wal"),
        )?;
        let output = Command::new(support::gentrail_bin())
            .arg("scan")
            .arg("--home")
            .arg(home.path())
            .args(["--as-of", "2026-05-31T00:00:00Z"])
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8(output.stderr)?.contains("credentials.json"));
    }
    Ok(())
}

#[test]
fn agy_jsonl_and_native_sqlite_wal_agree() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let root = ".gemini/antigravity-cli/conversations";
    install(
        home.path(),
        &format!("{root}/session.jsonl"),
        include_bytes!("fixtures/agy.jsonl"),
    )?;
    let (reference, first) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    let (_, second) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(first, second);
    let expected = json!({"tasks":1,"tool_calls":3,"failed_tool_calls":1,"retry_loops":0,"repeated_tool_approaches":0,
        "risky_action_categories":{},"risky_action_tools":{},"pii_output_categories":{"email":1},"tool_approvals":null,
        "potentially_risky_actions":0,"potential_pii_outputs":1,
        "frustration":{"correction_turns":0,"repeated_prompts":0,"rapid_aborts":0,"tool_failure_streaks":0}});
    assert_eq!(reference["agy"], expected);
    // The command's output was cut off, so its size is unknown.
    let sizes = json!({"outputs":2,"characters":41,"over_20000_characters":0,"by_tool":{
        "unknown":{"outputs":2,"characters":41,"over_20000_characters":0}}});
    assert_eq!(reference["usage"]["tool_output_sizes"], sizes);
    fs::remove_file(home.path().join(root).join("session.jsonl"))?;
    let path = home.path().join(root).join("session.db");
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
    connection.execute_batch(include_str!("fixtures/agy.sql"))?;
    install(
        home.path(),
        &format!("{root}/auth.json"),
        b"invalid-credential-canary",
    )?;
    install(
        home.path(),
        &format!("{root}/credentials.db"),
        b"invalid-credential-canary",
    )?;
    let (active, first) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    let (_, second) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(first, second);
    assert_eq!(active["agy"], expected);
    assert_eq!(active["usage"]["tool_output_sizes"], sizes);
    assert_eq!(active["coverage"]["unsupported_files"], 0);
    assert_eq!(active["coverage"]["unsupported_records"], 0);
    assert_eq!(
        active["coverage"]["files"], 2,
        "main database and WAL are bounded artifacts"
    );
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(connection);
    let (closed, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(closed["agy"], expected);
    assert_eq!(closed["coverage"]["files"], 1);
    Ok(())
}
