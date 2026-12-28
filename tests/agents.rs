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
    // SQLite ignores a journal without its header.
    let (report, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(report["coverage"]["unsupported_files"], 0);
    assert_eq!(report["agy"]["tool_calls"], 3);
    assert_eq!(
        fs::read(root.join("session.sqlite3-journal"))?,
        b"possibly-hot-journal"
    );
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
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["coverage"]["bounded"]["skipped_files"], 1);
        assert_eq!(report["agy"]["tool_calls"], 0);
        assert!(!String::from_utf8(output.stdout)?.contains("credentials.json"));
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

#[test]
fn a_call_without_an_id_leaves_out_only_itself() -> Result<(), Box<dyn std::error::Error>> {
    let time = "2026-05-01T00:00:00Z";
    let agy = |id: &str, arguments: &str| {
        json!({"type": "MCP_TOOL", "status": "DONE", "mcpTool": {"resultString": "ok"},
            "metadata": {"createdAt": time, "toolCall":
                {"id": id, "name": "tool", "argumentsJson": arguments}}})
    };
    let claude = |id: Option<&str>| {
        json!({"type": "assistant", "timestamp": time, "message": {"content":
            [{"type": "tool_use", "id": id, "name": "Read", "input": {}}]}})
    };
    let codex = |id: Option<&str>| {
        json!({"type": "response_item", "timestamp": time, "payload":
            {"type": "function_call", "name": "shell", "call_id": id, "arguments": "{}"}})
    };
    let pi = |id: Option<&str>| {
        json!({"type": "message", "timestamp": time, "message": {"role": "assistant", "content":
            [{"type": "toolCall", "id": id, "name": "bash", "arguments": {}}]}})
    };
    let files = [
        (
            "agy",
            ".gemini/antigravity-cli/conversations/a.jsonl",
            // Arguments that are cut off don't hide the call.
            vec![agy("1", "{}"), agy("", "{}"), agy("2", "{\"a\":")],
            1,
        ),
        (
            "claude",
            ".claude/projects/p/a.jsonl",
            vec![claude(Some("1")), claude(None), claude(Some("2"))],
            0,
        ),
        (
            "codex",
            ".codex/sessions/a.jsonl",
            vec![codex(Some("1")), codex(None), codex(Some("2"))],
            0,
        ),
        (
            "pi",
            ".pi/agent/sessions/p/a.jsonl",
            vec![pi(Some("1")), pi(None), pi(Some("2"))],
            0,
        ),
        (
            "omp",
            ".omp/agent/sessions/p/a.jsonl",
            vec![pi(Some("1")), pi(None), pi(Some("2"))],
            0,
        ),
    ];
    let home = TempDir::new()?;
    for (_, path, lines, _) in &files {
        let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
        install(home.path(), path, lines.as_bytes())?;
    }
    let (report, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    for (agent, _, _, invalid) in &files {
        assert_eq!(report[agent]["tool_calls"], 2, "{agent}");
        let coverage = &report["coverage"]["by_agent"][agent];
        assert_eq!(coverage["left_out_calls"], 1, "{agent}");
        assert_eq!(coverage["invalid_records"], *invalid, "{agent}");
    }
    assert_eq!(report["coverage"]["left_out_calls"], 5);
    let output = Command::new(support::gentrail_bin())
        .args([
            "scan",
            "--text",
            "--as-of",
            "2026-05-31T00:00:00Z",
            "--home",
        ])
        .arg(home.path())
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("Left out: 5 tool calls"), "{text}");
    Ok(())
}

#[test]
fn an_open_transaction_is_undone_in_a_copy() -> Result<(), Box<dyn std::error::Error>> {
    let work = TempDir::new()?;
    let database = work.path().join("session.db");
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch(include_str!("fixtures/agy.sql"))?;
    // A small cache makes SQLite write to the database before the commit.
    connection.execute_batch(
        "PRAGMA cache_size=2; BEGIN; UPDATE steps SET step_payload=zeroblob(20000);
         INSERT INTO steps SELECT idx+100, zeroblob(20000) FROM steps;",
    )?;
    let home = TempDir::new()?;
    // Also the folder of the IDE, which few people have.
    let root = home.path().join(".gemini/antigravity-ide/conversations");
    fs::create_dir_all(&root)?;
    for name in ["session.db", "session.db-journal"] {
        fs::copy(work.path().join(name), root.join(name))?;
    }
    drop(connection);
    let files = || -> std::io::Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            files.push((entry.file_name(), fs::read(entry.path())?));
        }
        files.sort();
        Ok(files)
    };
    let before = files()?;
    assert_eq!(before.len(), 2);
    let (report, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(report["agy"]["tool_calls"], 3);
    assert_eq!(report["coverage"]["invalid_records"], 0);
    assert_eq!(report["coverage"]["files"], 1);
    assert!(files()? == before, "the scan changed a file of the agent");

    // The end of a journal can name a file that SQLite then deletes.
    let mut journal = before[1].1.clone();
    journal.extend([0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    fs::write(root.join("session.db-journal"), journal)?;
    let (report, _) = scan(home.path(), "2026-05-31T00:00:00Z")?;
    assert_eq!(report["agy"]["tool_calls"], 0);
    assert_eq!(report["coverage"]["bounded"]["skipped_files"], 1);
    Ok(())
}
