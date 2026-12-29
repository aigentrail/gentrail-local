use super::*;
use std::fs;
use std::io::Cursor;
use tempfile::TempDir;

fn end() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
        .unwrap_or_else(|error| panic!("fixture timestamp: {error}"))
        .with_timezone(&Utc)
}

fn empty_report() -> Report {
    Report {
        schema_version: 1,
        window_start: end() - Duration::days(30),
        window_end_exclusive: end(),
        claude: Counts::default(),
        codex: Counts::default(),
        pi: Counts::default(),
        omp: Counts::default(),
        agy: Counts::default(),
        coverage: Coverage::default(),
        diagnostics: crate::agent::Diagnostics::default(),
        projects: Default::default(),
        by_agent: Default::default(),
        facts: Default::default(),
        problems: Vec::new(),
        verification: None,
    }
}

fn transcript(home: &Path, relative: &str, data: &[u8]) -> io::Result<()> {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    fs::write(path, data)
}

// Integration: Reconcile calls across a complete Codex transcript on disk.
#[test]
fn codex_counts_results_separately_from_calls() -> Result<(), Box<dyn std::error::Error>> {
    use std::fmt::Write;
    let home = TempDir::new()?;
    let mut data = String::new();
    for i in 0..1669 {
        writeln!(
            data,
            r#"{{"timestamp":"2026-01-15T00:00:00Z","type":"response_item","payload":{{"type":"function_call","call_id":"{i}","name":"exec_command","arguments":"{{}}"}}}}"#
        )?;
    }
    for i in 0..1676 {
        let id = if i < 1668 { i } else { i + 1 };
        writeln!(
            data,
            r#"{{"timestamp":"2026-01-15T00:00:01Z","type":"response_item","payload":{{"type":"function_call_output","call_id":"{id}","output":"Output:\nExit code: 1"}}}}"#
        )?;
    }
    transcript(
        home.path(),
        ".config/codex/sessions/demo.jsonl",
        data.as_bytes(),
    )?;
    transcript(
        home.path(),
        ".claude/projects/excluded.jsonl",
        b"bad record\n",
    )?;
    for _ in 0..2 {
        let selection = Selection::new(Scope::User, end(), vec![Source::Codex], None)?;
        let a = selection.analyze(home.path(), &|source| assert_eq!(source, Source::Codex))?;
        assert_eq!(a.codex.tool_calls, 1669);
        assert_eq!(a.codex.failed_tool_calls, 0);
        assert_eq!(a.coverage.files, 1);
        assert_eq!(a.coverage.invalid_records, 0);
        let c = &a.coverage.by_source[&Source::Codex];
        assert_eq!((c.unknown, c.unmatched, c.unresolved), (1676, 8, 1));
    }
    Ok(())
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn project_attribution_never_replays_a_preamble(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let preamble = tc.draw(gs::integers::<u8>().min_value(1).max_value(16));
    let tasks = tc.draw(gs::integers::<u8>().min_value(1).max_value(16));
    let scope = Scope::Dir("/selected".into());
    let task = r#"{"type":"event_msg","timestamp":"2026-01-03T00:00:00Z","payload":{"type":"user_message"}}"#;
    let leading = format!("{task}\n").repeat(usize::from(preamble));
    let trailing = format!("{task}\n").repeat(usize::from(tasks));
    let scan = |data: &str| {
        let mut report = empty_report();
        scan_file(
            &mut Cursor::new(data.as_bytes()),
            Source::Codex,
            Path::new(""),
            &mut report,
            &mut 0,
            &scope,
            None,
            &Default::default(),
        )?;
        Ok::<_, String>(report)
    };
    assert_eq!(scan(&leading).unwrap().coverage.unsupported_files, 1);
    let header = |cwd| {
        serde_json::json!({
            "type": "session_meta", "timestamp":"2026-01-03T00:00:00Z", "payload":{"cwd":cwd}
        })
    };
    let matching = header("/selected/project");
    let outside = header("/selected-other");
    let mut input = format!("{leading}{matching}\n{trailing}");
    if tc.draw(gs::booleans()) {
        input.pop();
    }
    let report = scan(&input).unwrap();
    assert_eq!(report.codex.tasks, u64::from(tasks));
    assert_eq!(report.coverage.unattributed_records, u64::from(preamble));
    assert_eq!(report.coverage.unsupported_files, 0);
    let excluded = scan(&format!("{leading}{outside}\n{trailing}")).unwrap();
    assert_eq!(excluded.codex, Counts::default());
    assert_eq!(excluded.coverage.outside_scope_files, 1);
    assert!(scan(&format!("{input}\n{outside}")).is_err());
}

// Integration: Restrict filesystem discovery and verify the serialized report.
#[test]
fn fixed_roots_window_and_aggregate_privacy() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let claude = br#"{"timestamp":"2026-01-01T23:59:59Z","type":"user","message":{"content":"excluded"}}
{"timestamp":"2026-01-02T00:00:00Z","type":"user","message":{"content":"private-canary"}}
{"timestamp":"2026-01-05T00:00:00Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"private-id","name":"Read","input":{"path":"private-path"}}]}}
{"timestamp":"2026-02-01T00:00:00Z","type":"user","message":{"content":"excluded"}}
private-canary invalid
{"type":"user"}
"#;
    transcript(home.path(), ".claude/projects/z/session.jsonl", claude)?;
    transcript(home.path(), ".codex/sessions/a.jsonl", br#"{"timestamp":"2026-01-03T00:00:00Z","type":"event_msg","payload":{"type":"user_message","message":"private-canary"}}"#)?;
    transcript(home.path(), ".codex/archived_sessions/b.jsonl", br#"{"timestamp":"2026-01-04T00:00:00Z","type":"event_msg","payload":{"type":"user_message","message":"private-canary"}}"#)?;
    transcript(home.path(), ".codex/unrelated/ignored.jsonl", claude)?;
    transcript(home.path(), ".claude/projects/ignored.JSONL", claude)?;
    let report = scan(home.path(), end())?;
    assert_eq!(report, scan(home.path(), end())?);
    assert_eq!(report.claude.tasks, 1);
    assert_eq!(report.claude.tool_calls, 1);
    assert_eq!(report.codex.tasks, 2);
    assert_eq!(report.coverage.files, 3);
    assert_eq!(report.coverage.invalid_records, 1);
    assert_eq!(report.coverage.undated_records, 1);
    assert_eq!(report.coverage.unresolved_tool_calls, 1);
    let encoded = serde_json::to_string(&report)?;
    assert!(!encoded.contains("private-"));
    assert!(!encoded.contains(&home.path().to_string_lossy().to_string()));
    assert_eq!(
        serde_json::to_value(&report)?["window_start"],
        "2026-01-02T00:00:00Z"
    );
    let fractional = scan(home.path(), end() + Duration::milliseconds(120))?;
    assert_eq!(
        serde_json::to_value(fractional)?["window_end_exclusive"],
        "2026-02-01T00:00:00.12Z"
    );
    Ok(())
}

// Integration: Codex compresses a session in place a week after its last change.
#[test]
fn compressed_codex_sessions_count_like_the_original() -> Result<(), Box<dyn std::error::Error>> {
    let plain = include_bytes!("../../../tests/fixtures/codex.jsonl");
    let compressed = include_bytes!("../../../tests/fixtures/codex.jsonl.zst");
    let original = TempDir::new()?;
    transcript(original.path(), ".codex/sessions/2026/a.jsonl", plain)?;
    let expected = scan(original.path(), end())?;
    assert!(expected.codex.tool_calls > 0);

    let home = TempDir::new()?;
    let cached = || scan_cached(home.path(), end(), &Scope::User);
    transcript(home.path(), ".codex/sessions/2026/a.jsonl", plain)?;
    assert_eq!(cached()?, expected);
    // Both files exist until Codex removes the original.
    transcript(home.path(), ".codex/sessions/2026/a.jsonl.zst", compressed)?;
    assert_eq!(cached()?, expected);
    assert_eq!(scan(home.path(), end())?, expected);
    fs::remove_file(home.path().join(".codex/sessions/2026/a.jsonl"))?;
    assert_eq!(cached()?, expected);
    assert_eq!(cached()?, expected);
    assert_eq!(scan(home.path(), end())?, expected);
    // Continuing the session restores the original.
    fs::remove_file(home.path().join(".codex/sessions/2026/a.jsonl.zst"))?;
    transcript(home.path(), ".codex/sessions/2026/a.jsonl", plain)?;
    assert_eq!(cached()?, expected);
    // No other agent writes this format.
    transcript(home.path(), ".claude/projects/a.jsonl.zst", compressed)?;
    assert_eq!(cached()?.coverage.files, 1);
    Ok(())
}

// Integration: A truncated .jsonl.zst session is counted as skipped without losing valid sessions across scopes and cache.
#[test]
fn a_damaged_compressed_session_only_loses_itself() -> Result<(), Box<dyn std::error::Error>> {
    let header = r#"{"timestamp":"2026-01-03T00:00:00Z","type":"session_meta","payload":{"cwd":"/selected"}}"#;
    let task = r#"{"timestamp":"2026-01-03T00:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"task"}}"#;
    // Enough blocks to read some records before the end is missing.
    let session = format!("{header}\n{}", format!("{task}\n").repeat(4000));
    let mut cut = ruzstd::encoding::compress_to_vec(
        session.as_bytes(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    cut.truncate(cut.len() - 10);
    let home = TempDir::new()?;
    transcript(home.path(), ".codex/archived_sessions/cut.jsonl.zst", &cut)?;
    let good = format!("{header}\n{task}\n");
    transcript(home.path(), ".codex/sessions/good.jsonl", good.as_bytes())?;
    for scope in [Scope::User, Scope::Dir("/selected".into())] {
        for report in [
            scan_scoped(home.path(), end(), &scope)?,
            scan_cached(home.path(), end(), &scope)?,
            scan_cached(home.path(), end(), &scope)?,
        ] {
            assert_eq!(report.codex.tasks, 1);
            assert_eq!(report.coverage.files, 2);
            let skipped = report.coverage.bounded.map(|bounds| bounds.skipped_files);
            assert_eq!(skipped, Some(1));
        }
    }
    Ok(())
}

// Exhaustive: Cover every line ending and both sides of the record limit.
#[test]
fn line_framing_and_record_budget() -> Result<(), Box<dyn std::error::Error>> {
    let raw = br#"{"timestamp":"2026-01-03T00:00:00Z","type":"user","message":{"content":"task"}}"#;
    for ending in [b"\n".as_slice(), b"\r\n", b"", b"\r"] {
        let mut bytes = raw.to_vec();
        bytes.extend_from_slice(ending);
        let mut report = empty_report();
        scan_file(
            &mut Cursor::new(bytes),
            Source::Claude,
            Path::new(""),
            &mut report,
            &mut 0,
            &Scope::User,
            None,
            &Default::default(),
        )?;
        assert_eq!(report.claude.tasks, 1);
    }
    for length in [RECORD_BYTES_MAX - 1, RECORD_BYTES_MAX, RECORD_BYTES_MAX + 1] {
        for newline in [false, true] {
            let mut bytes = vec![b'x'; length];
            if newline {
                bytes.push(b'\n');
            }
            let mut report = empty_report();
            scan_file(
                &mut Cursor::new(bytes),
                Source::Claude,
                Path::new(""),
                &mut report,
                &mut 0,
                &Scope::User,
                None,
                &Default::default(),
            )?;
            assert_eq!(
                report
                    .coverage
                    .bounded
                    .as_ref()
                    .map(|bounds| bounds.oversized_records),
                (length >= RECORD_BYTES_MAX).then_some(1)
            );
        }
    }
    Ok(())
}

// Regression: A fragmented oversized line must break pending call associations.
#[test]
fn oversized_records_resume_at_line_boundaries_without_bridging_calls()
-> Result<(), Box<dyn std::error::Error>> {
    let call = br#"{"timestamp":"2026-01-03T00:00:00Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"call","name":"Bash","input":{"command":"ls"}}]}}"#;
    let result = br#"{"timestamp":"2026-01-03T00:00:01Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"call","is_error":true,"content":"failed"}]}}"#;
    let task =
        br#"{"timestamp":"2026-01-03T00:00:02Z","type":"user","message":{"content":"task"}}"#;
    let mut bytes = call.to_vec();
    bytes.push(b'\n');
    bytes.extend(std::iter::repeat_n(b'x', RECORD_BYTES_MAX + 3));
    bytes.push(b'\n');
    bytes.extend_from_slice(result);
    bytes.push(b'\n');
    bytes.extend_from_slice(task);
    struct Chunks<'a> {
        bytes: &'a [u8],
        size: usize,
    }
    impl Read for Chunks<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = output.len().min(self.size).min(self.bytes.len());
            output[..count].copy_from_slice(&self.bytes[..count]);
            self.bytes = &self.bytes[count..];
            Ok(count)
        }
    }
    let mut expected = None;
    for size in [1, 127, 8192] {
        let mut report = empty_report();
        scan_file(
            &mut Chunks {
                bytes: &bytes,
                size,
            },
            Source::Claude,
            Path::new(""),
            &mut report,
            &mut 0,
            &Scope::User,
            None,
            &Default::default(),
        )?;
        assert_eq!(report.claude.tasks, 1);
        assert_eq!(report.claude.tool_calls, 1);
        assert_eq!(report.claude.failed_tool_calls, 0);
        assert_eq!(report.coverage.unresolved_tool_calls, 1);
        assert_eq!(report.coverage.unmatched_tool_results, 1);
        assert_eq!(
            report
                .coverage
                .bounded
                .as_ref()
                .map(|bounds| bounds.oversized_records),
            Some(1)
        );
        if let Some(expected) = &expected {
            assert_eq!(&report, expected);
        }
        expected = Some(report);
    }
    Ok(())
}

// Exhaustive: Cross both restricted scopes with file and total budget exhaustion.
#[test]
fn bounded_scope_files_are_excluded_atomically() -> Result<(), Box<dyn std::error::Error>> {
    let admitted = b"{\"timestamp\":\"2026-01-03T00:00:00Z\",\"cwd\":\"/selected\",\"type\":\"user\",\"message\":{\"content\":\"task\"}}\n";
    let mut bytes = admitted.to_vec();
    bytes.extend_from_slice(b"{\"cwd\":\"/outside\",\"padding\":\"");
    bytes.extend(std::iter::repeat_n(b'x', RECORD_BYTES_MAX));
    bytes.extend_from_slice(b"\"}\n");
    for scope in [
        Scope::Repo("/selected".into()),
        Scope::Dir("/selected".into()),
    ] {
        let mut total_bytes = 0;
        let mut report = empty_report();
        report.claude.tasks = 7;
        report.coverage.bound().traversal_limited = true;
        scan_file(
            &mut Cursor::new(&bytes),
            Source::Claude,
            Path::new(""),
            &mut report,
            &mut total_bytes,
            &scope,
            None,
            &Default::default(),
        )?;
        assert_eq!(
            report.claude.tasks, 7,
            "bounded metadata must not admit a file prefix"
        );
        assert_eq!(
            report
                .coverage
                .bounded
                .as_ref()
                .map(|bounds| bounds.skipped_files),
            Some(1)
        );
    }
    Ok(())
}

// Integration: Keep other agents visible after a large transcript hits its limit.
#[test]
fn many_records_and_other_agents_survive_oversized_local_data()
-> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let task = b"{\"timestamp\":\"2026-01-03T00:00:00Z\",\"type\":\"user\",\"message\":{\"content\":\"task\"}}\n";
    let mut bytes = task.repeat(50_000);
    bytes.extend(std::iter::repeat_n(b'x', RECORD_BYTES_MAX));
    bytes.push(b'\n');
    bytes.extend_from_slice(task);
    transcript(home.path(), ".claude/projects/heavy.jsonl", &bytes)?;
    transcript(
        home.path(),
        ".codex/sessions/session.jsonl",
        include_bytes!("../../../tests/fixtures/codex.jsonl"),
    )?;
    let report = scan(home.path(), end())?;
    assert_eq!(report.claude.tasks, 50_001);
    assert!(report.codex.tool_calls > 0);
    let json = serde_json::to_value(&report)?;
    assert_eq!(json["coverage"]["bounded"]["oversized_records"], 1);
    Ok(())
}

#[cfg(unix)]
// Integration: Verify OS-level link and special file handling.
#[test]
fn links_and_special_files_are_not_followed() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    let home = TempDir::new()?;
    let outside = TempDir::new()?;
    transcript(outside.path(), "secret.jsonl", b"private-canary")?;
    fs::create_dir_all(home.path().join(".claude/projects"))?;
    let directory = home.path().join(".claude/projects");
    symlink(
        outside.path().join("secret.jsonl"),
        directory.join("linked.jsonl"),
    )?;
    symlink(outside.path(), directory.join("linked-directory"))?;
    let _socket = UnixListener::bind(directory.join("socket.jsonl"))?;
    symlink(outside.path(), home.path().join(".codex"))?;
    let report = scan(home.path(), end())?;
    assert_eq!(report.coverage.files, 0);
    assert_eq!(report.coverage.unreadable_entries, 5);
    assert_eq!(report.coverage.missing_roots, 11);
    // The open refuses a replacement symlink independently of metadata checks.
    let capability = Dir::open_ambient_dir(&directory, cap_std::ambient_authority())?;
    assert!(open_transcript(&capability, &OsString::from("linked.jsonl")).is_err());
    let linked_home = outside.path().join("home");
    symlink(home.path(), &linked_home)?;
    assert_eq!(scan(&linked_home, end())?, report);
    Ok(())
}

// Integration: Exercise traversal depth limit against real directories.
#[test]
fn missing_roots_and_graceful_filesystem_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let report = scan(home.path(), end())?;
    assert_eq!(report.coverage.missing_roots, 14);
    transcript(home.path(), ".claude/projects/one.jsonl", b"")?;
    let root = home.path().join(".claude/projects");
    let directory = Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
    fs::create_dir(root.join("child"))?;
    let mut report = empty_report();
    scan_directory(
        &directory,
        &root,
        DEPTH_MAX,
        Source::Claude,
        &mut report,
        &mut Budget::default(),
        &Scope::User,
        &mut ScanCache::default(),
        None,
        &AtomicU64::new(0),
    )?;
    assert!(
        report
            .coverage
            .bounded
            .as_ref()
            .is_some_and(|bounds| bounds.traversal_limited)
    );
    let invalid = scan(Path::new("relative"), end());
    assert!(invalid.is_err());
    Ok(())
}

// Integration: Scan large on-disk histories without truncating valid sessions.
#[test]
fn developer_histories_admit_large_outputs_and_long_sessions()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let home = TempDir::new()?;
    let path = ".pi/agent/sessions/project/long.jsonl";
    transcript(home.path(), path, b"")?;
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(home.path().join(path))?;
    let text = format!("{} tail@example.com", "x".repeat(9 << 20));
    let call = serde_json::json!({"type":"message","timestamp":"2026-01-03T00:00:00Z","message":{"role":"assistant","content":[{"type":"toolCall","id":"large","name":"read","arguments":{}}]}});
    let result = serde_json::json!({"type":"message","timestamp":"2026-01-03T00:00:01Z","message":{"role":"toolResult","toolCallId":"large","isError":false,"content":[{"type":"text","text":text}]}});
    let result = serde_json::to_vec(&result)?;
    for _ in 0..8 {
        serde_json::to_writer(&mut file, &call)?;
        file.write_all(b"\n")?;
        file.write_all(&result)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    assert!(file.metadata()?.len() > 64 << 20);
    let large = "x".repeat(2 << 20);
    transcript(
        home.path(),
        ".claude/projects/project/large.jsonl",
        &serde_json::to_vec(&serde_json::json!({
            "type":"assistant","timestamp":"2026-01-03T00:00:00Z",
            "message":{"content":[{"type":"text","text":large},{"type":"image","source":{"type":"base64","data":large}}]}
        }))?,
    )?;
    transcript(
        home.path(),
        ".codex/sessions/large.jsonl",
        &serde_json::to_vec(&serde_json::json!({
            "type":"response_item","timestamp":"2026-01-03T00:00:00Z",
            "payload":{"type":"function_call_output","call_id":"unmatched","output":large}
        }))?,
    )?;
    let report = scan(home.path(), end())?;
    assert_eq!(report.coverage.files, 3);
    assert_eq!(report.coverage.bounded, None);
    assert_eq!(report.coverage.invalid_records, 0);
    assert_eq!(report.pi.tool_calls, 8);
    assert_eq!(report.pi.failed_tool_calls, 0);
    assert_eq!(report.pi.potential_pii_outputs, 8);
    Ok(())
}

/// A session of Claude Code with calls that fail, and with what can stand between
/// them. `kinds` and `parts` choose the lines.
fn mixed_session(tc: &hegel::TestCase, name: &str, shared: &mut Vec<String>) -> Vec<String> {
    use hegel::generators as gs;
    use serde_json::json;
    let mut lines = Vec::new();
    let mut has_oversized = false;
    // Near the first or the last moment of the window, or inside.
    let start = match tc.draw(gs::integers::<u8>().max_value(2)) {
        0 => end() - Duration::days(30) - Duration::seconds(8),
        1 => end() - Duration::seconds(8),
        _ => end() - Duration::days(3),
    };
    let dated = |lines: &mut Vec<String>, mut value: serde_json::Value| {
        let number = lines.len() as i64;
        value["timestamp"] = json!(start + Duration::seconds(number));
        value["uuid"] = json!(format!("00000000-0000-4000-8000-{name}{number:08}"));
        value["sessionId"] = json!(name);
        lines.push(value.to_string());
    };
    for index in 0..tc.draw(gs::integers::<u8>().max_value(24)) {
        let id = format!("{name}-{index}");
        let call = |command: &str| {
            json!({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": id, "name": "Bash", "input": {"command": command}}]}})
        };
        let result = |failed: bool| {
            json!({"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": id, "is_error": failed, "content": "x"}]}})
        };
        let request = json!({"type": "user", "message": {"role": "user", "content": "Again"}});
        match tc.draw(gs::integers::<u8>().max_value(26)) {
            0..=11 => {
                dated(&mut lines, call("make"));
                dated(&mut lines, result(true));
            }
            12 => {
                dated(&mut lines, call("make test"));
                dated(&mut lines, result(true));
            }
            13 => {
                dated(&mut lines, call("make"));
                dated(&mut lines, result(false));
            }
            14 => dated(&mut lines, call("make")),
            15 => dated(&mut lines, result(true)),
            16 => dated(&mut lines, request),
            17 => dated(&mut lines, json!({"type": "attachment", "attachment": {}})),
            18 => dated(
                &mut lines,
                json!({"type": "assistant", "message": {"content": 5}}),
            ),
            19 => lines.push(r#"{"type":"summary","summary":"x"}"#.into()),
            20 => lines.push(request.to_string()),
            21 => lines.push(r#"{"type":"attachment","attachment":{}}"#.into()),
            22 => lines.push(r#"{"type":"queue-operation"}"#.into()),
            23 => lines.push("{broken".into()),
            24 if !has_oversized => {
                has_oversized = true;
                lines.push("x".repeat(RECORD_BYTES_MAX + 1));
            }
            // A line that another session has too, with or without a call.
            _ if !shared.is_empty() => {
                let index = tc.draw(gs::integers::<usize>().max_value(shared.len() - 1));
                lines.push(shared[index].clone());
            }
            _ => {}
        }
    }
    shared.extend(lines.iter().filter(|line| line.len() < 1000).cloned());
    lines
}

// Property: The total of retry loops and the number of the suggestion are the same,
// whatever stands between the calls and however many scans read the sessions.
#[hegel::test]
#[allow(clippy::unwrap_used)]
fn retry_loops_and_their_suggestion_have_one_number(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let home = TempDir::new().unwrap();
    let mut shared = Vec::new();
    let sessions = ["aaaa", "bbbb"].map(|name| (name, mixed_session(&tc, name, &mut shared)));
    // The first scan can see only a part of each session.
    for is_whole in [false, true] {
        for (name, lines) in &sessions {
            let part = if is_whole {
                lines.len()
            } else {
                tc.draw(gs::integers::<usize>().max_value(lines.len()))
            };
            let mut text = lines[..part].join("\n");
            text.push('\n');
            let path = format!(".claude/projects/app/{name}.jsonl");
            transcript(home.path(), &path, text.as_bytes()).unwrap();
        }
        // The second scan with the same end reads what the first one stored.
        for _ in 0..2 {
            let analysis = analyze(home.path(), end(), &Scope::User).unwrap();
            let id = "claude-unchanged-retries";
            let history = crate::history::History::open(home.path()).unwrap();
            let stored = crate::impact::observed(&history, &Scope::User, id).unwrap();
            assert_eq!(
                stored.map_or(0, |stored| stored.count),
                analysis.report.claude.retry_loops
            );
            let shown = analysis.recommendations.iter().find(|item| item.id == id);
            if let Some(shown) = shown {
                assert_eq!(shown.count, analysis.report.claude.retry_loops);
            }
        }
    }
}
