//! A fork copies records of an earlier session into a new file. The scan counts each
//! record once, also when the original or the fork appears between two scans.
use gentrail_local::report::{Counts, Report};
use gentrail_local::{scan, scope::Scope};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const END: &str = "2026-02-01T00:00:00Z";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Agent {
    Claude,
    ClaudeSdk,
    Codex,
    Pi,
    Omp,
}
use Agent::*;
const AGENTS: [Agent; 5] = [Claude, ClaudeSdk, Codex, Pi, Omp];

fn uuid(session: &str, number: usize) -> String {
    let session = session.bytes().fold(7_u64, |sum, byte| {
        sum.wrapping_mul(31).wrapping_add(byte.into())
    });
    format!("{:08x}-0000-4000-8000-{number:012x}", session & 0xffff_ffff)
}

fn at(second: usize) -> String {
    format!(
        "2026-01-10T{:02}:{:02}:{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

impl Agent {
    fn path(self, session: &str) -> String {
        match self {
            Claude | ClaudeSdk => format!(".claude/projects/-work-demo/{session}.jsonl"),
            Codex => format!(".codex/sessions/2026/01/10/rollout-{session}.jsonl"),
            Pi => format!(".pi/agent/sessions/-work-demo/{session}.jsonl"),
            Omp => format!(".omp/agent/sessions/-work-demo/{session}.jsonl"),
        }
    }

    fn header(self, session: &str, second: usize, parent: Option<&str>) -> Vec<Value> {
        match self {
            Claude | ClaudeSdk => Vec::new(),
            Codex => {
                let mut payload =
                    json!({"id": uuid(session, 0), "source": "cli", "cwd": "/work/demo"});
                if let Some(parent) = parent {
                    payload["forked_from_id"] = json!(uuid(parent, 0));
                }
                vec![json!({"timestamp": at(second), "type": "session_meta", "payload": payload})]
            }
            Pi | Omp => {
                let mut header = json!({"type": "session", "id": session, "timestamp": at(second),
                    "cwd": "/work/demo"});
                if let Some(parent) = parent {
                    header["parentSession"] = json!(parent);
                    if self == Omp {
                        header["forkTrigger"] = json!("fork");
                    }
                }
                vec![header]
            }
        }
    }

    /// One request with one failed call and one answer. `done` counts the requests
    /// of the session up to this one, which Codex needs for its running totals.
    fn turn(self, session: &str, second: usize, text: &str, done: u64) -> Vec<Value> {
        let call = format!("call-{session}-{second}");
        let input = json!({"command": "rm -rf build"});
        match self {
            Claude | ClaudeSdk => {
                let record = |step: usize, kind: &str, message: Value| {
                    json!({"type": kind, "sessionId": session, "cwd": "/work/demo",
                        "uuid": uuid(session, second + step), "timestamp": at(second + step),
                        "message": message})
                };
                vec![
                    record(0, "user", json!({"role": "user", "content": text})),
                    record(
                        1,
                        "assistant",
                        json!({"id": format!("m-{session}-{second}"),
                        "role": "assistant", "model": "claude-sonnet-4-5",
                        "usage": {"input_tokens": 1000, "output_tokens": 100},
                        "content": [{"type": "tool_use", "id": call, "name": "Bash", "input": input}]}),
                    ),
                    record(
                        2,
                        "user",
                        json!({"role": "user", "content": [{"type": "tool_result",
                        "tool_use_id": call, "is_error": true, "content": "failed"}]}),
                    ),
                ]
            }
            Codex => {
                let record = |step: usize, kind: &str, payload: Value| json!({"timestamp": at(second + step), "type": kind, "payload": payload});
                let turn = uuid(session, second);
                vec![
                    record(
                        0,
                        "event_msg",
                        json!({"type": "task_started", "turn_id": turn}),
                    ),
                    record(
                        0,
                        "turn_context",
                        json!({"turn_id": turn, "model": "gpt-5.5",
                        "cwd": "/work/demo"}),
                    ),
                    record(
                        0,
                        "event_msg",
                        json!({"type": "user_message", "message": text}),
                    ),
                    record(
                        1,
                        "response_item",
                        json!({"type": "function_call", "call_id": call,
                        "name": "shell", "arguments": input.to_string()}),
                    ),
                    record(
                        2,
                        "response_item",
                        json!({"type": "function_call_output",
                        "call_id": call, "output": "Process exited with code 1\nfailed"}),
                    ),
                    record(
                        2,
                        "event_msg",
                        json!({"type": "token_count", "info": {
                        "total_token_usage": {"input_tokens": 1000 * done,
                            "output_tokens": 100 * done, "total_tokens": 1100 * done},
                        "last_token_usage": {"input_tokens": 1000, "output_tokens": 100,
                            "total_tokens": 1100}}}),
                    ),
                    record(
                        2,
                        "event_msg",
                        json!({"type": "task_complete", "turn_id": turn}),
                    ),
                ]
            }
            Pi | Omp => {
                let record = |step: usize, message: Value| {
                    json!({"type": "message", "id": format!("{session}{}", second + step),
                        "timestamp": at(second + step), "message": message})
                };
                vec![
                    record(
                        0,
                        json!({"role": "user", "content": [{"type": "text", "text": text}]}),
                    ),
                    record(
                        1,
                        json!({"role": "assistant", "model": "claude-sonnet-4-5",
                        "stopReason": "toolUse", "usage": {"input": 1000, "output": 100},
                        "content": [{"type": "toolCall", "id": call, "name": "bash",
                            "arguments": input}]}),
                    ),
                    record(
                        2,
                        json!({"role": "toolResult", "toolCallId": call, "isError": true,
                        "content": [{"type": "text", "text": "failed"}]}),
                    ),
                ]
            }
        }
    }

    /// The records as the agent writes them into the fork.
    fn copy(self, records: &[Value], session: &str, second: usize) -> Vec<Value> {
        let copied = records.iter().enumerate().map(|(index, record)| {
            let mut record = record.clone();
            match self {
                Claude => record["sessionId"] = json!(session),
                ClaudeSdk => {
                    record["sessionId"] = json!(session);
                    let origin = record["uuid"].take();
                    record["uuid"] = json!(uuid(session, 100_000 + index));
                    record["forkedFrom"] = json!({"messageUuid": origin});
                    if index + 1 == records.len() {
                        record["timestamp"] = json!(at(second));
                    }
                }
                Codex => record["timestamp"] = json!(at(second)),
                Pi | Omp => {}
            }
            record
        });
        copied.collect()
    }

    fn counts(self, report: &Report) -> &Counts {
        match self {
            Claude | ClaudeSdk => &report.claude,
            Codex => &report.codex,
            Pi => &report.pi,
            Omp => &report.omp,
        }
    }
}

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> std::io::Result<Self> {
        Ok(Self(tempfile::tempdir()?))
    }

    fn write(&self, path: &str, records: &[Value]) -> std::io::Result<()> {
        let path = self.0.path().join(path);
        fs::create_dir_all(path.parent().unwrap_or(Path::new("")))?;
        let lines: String = records.iter().map(|record| format!("{record}\n")).collect();
        fs::write(path, lines)
    }

    /// Scans with the local store and without, which must give the same report.
    fn scan(&self, name: &str) -> Result<Report, Box<dyn std::error::Error>> {
        let end = END.parse()?;
        let fresh = scan::scan(self.0.path(), end)?;
        let cached = scan::scan_cached(self.0.path(), end, &Scope::User)?;
        assert_eq!(cached.claude, fresh.claude, "{name}");
        assert_eq!(cached.codex, fresh.codex, "{name}");
        assert_eq!(cached.pi, fresh.pi, "{name}");
        assert_eq!(cached.omp, fresh.omp, "{name}");
        assert_eq!(cached.projects, fresh.projects, "{name}");
        assert_eq!(cached.coverage, fresh.coverage, "{name}");
        // The view with recommendations reads the store in another way.
        let analyzed = scan::analyze(self.0.path(), end, &Scope::User)?.report;
        assert_eq!(analyzed.projects, fresh.projects, "{name}");
        assert_eq!(analyzed.coverage, fresh.coverage, "{name}");
        Ok(fresh)
    }
}

/// Every total of `requests` requests in `sessions` files with work of their own.
fn check(agent: Agent, report: &Report, requests: u64, sessions: u32, name: &str) {
    let counts = agent.counts(report);
    let projects = || report.projects.values();
    let found = [
        counts.tasks,
        counts.tool_calls,
        counts.failed_tool_calls,
        counts.potentially_risky_actions,
        projects().map(|project| project.tool_calls).sum(),
        projects().map(|project| project.input_tokens).sum::<u64>() / 1000,
        projects().map(|project| project.output_tokens).sum::<u64>() / 100,
    ];
    assert_eq!(found, [requests; 7], "{agent:?}: {name}");
    let found: u32 = projects().map(|project| project.sessions).sum();
    assert_eq!(found, sessions, "{agent:?}: {name}");
    assert_eq!(
        report.coverage.unmatched_tool_results, 0,
        "{agent:?}: {name}"
    );
    assert_eq!(
        report.coverage.unresolved_tool_calls, 0,
        "{agent:?}: {name}"
    );
}

// Regression: A fork counted the work of its original again.
#[test]
fn copied_records_count_once() -> TestResult {
    for agent in AGENTS {
        let home = Home::new()?;
        let [first, second, third] = ["a", "b", "c"].map(|session| agent.path(session));
        let mut original = agent.header("a", 0, None);
        original.extend(agent.turn("a", 10, "fix it", 1));
        original.extend(agent.turn("a", 20, "fix it", 2));
        let start = |session: &str, parent: &str, second: usize, copied: &[Value]| {
            let mut fork = agent.header(session, second, Some(parent));
            fork.extend(agent.copy(copied, session, second));
            fork
        };
        // Only Codex copies the header of the original too.
        let copied = &original[usize::from(matches!(agent, Pi | Omp))..];

        home.write(&second, &start("b", "a", 100, copied))?;
        check(agent, &home.scan("a fork alone")?, 2, 1, "a fork alone");

        home.write(&first, &original)?;
        let report = home.scan("the original appears")?;
        check(agent, &report, 2, 1, "the original appears");

        // The person asks in both, once with the same words as before.
        let mut fork = start("b", "a", 100, copied);
        fork.extend(agent.turn("b", 110, "fix it", 3));
        home.write(&second, &fork)?;
        original.extend(agent.turn("a", 120, "fix it", 3));
        home.write(&first, &original)?;
        let report = home.scan("both go on")?;
        check(agent, &report, 4, 2, "both go on");

        let again = &fork[usize::from(matches!(agent, Pi | Omp))..];
        let mut last = start("c", "b", 200, again);
        last.extend(agent.turn("c", 210, "then this", 4));
        home.write(&third, &last)?;
        let report = home.scan("a fork of the fork")?;
        check(agent, &report, 5, 3, "a fork of the fork");

        fs::remove_file(home.0.path().join(&first))?;
        // The SDK of Claude Code names only the file right above a copy.
        let report = home.scan("the original is gone")?;
        check(agent, &report, 4, 2, "the original is gone");
    }
    Ok(())
}

#[test]
fn a_codex_fork_of_a_session_before_the_window_counts_its_copies_once() -> TestResult {
    let home = Home::new()?;
    let mut original = Codex.header("a", 0, None);
    original.extend(Codex.turn("a", 10, "fix it", 1));
    let old: Vec<_> = original
        .iter()
        .map(|record| {
            let mut record = record.clone();
            record["timestamp"] = json!("2025-11-01T00:00:00Z");
            record
        })
        .collect();
    home.write(&Codex.path("a"), &old)?;
    let mut fork = Codex.header("b", 100, Some("a"));
    fork.extend(Codex.copy(&original, "b", 100));
    fork.extend(Codex.turn("b", 110, "go on", 2));
    home.write(&Codex.path("b"), &fork)?;
    check(Codex, &home.scan("old original")?, 2, 1, "old original");
    Ok(())
}

// Regression: The header of a subagent that a fork copied hid the person's requests.
#[test]
fn the_first_codex_header_names_the_session() -> TestResult {
    let home = Home::new()?;
    let mut records = Codex.header("b", 0, Some("a"));
    records.push(
        json!({"timestamp": at(0), "type": "session_meta", "payload": {
        "id": uuid("a", 0), "cwd": "/work/other",
        "source": {"subagent": {"thread_spawn": {"parent_thread_id": uuid("z", 0)}}}}}),
    );
    records.extend(Codex.turn("b", 10, "go", 1));
    home.write(&Codex.path("b"), &records)?;
    let report = home.scan("copied header")?;
    check(Codex, &report, 1, 1, "copied header");
    assert_eq!(report.projects["demo"].sub_agents, 0);
    Ok(())
}

#[test]
fn a_call_that_was_open_at_the_fork_counts_once() -> TestResult {
    for ends in [["a", "b"], ["b", "a"]] {
        let home = Home::new()?;
        let turn = Omp.turn("a", 10, "go", 1);
        for (session, parent) in [("a", None), ("b", Some("a"))] {
            let mut records = Omp.header(session, if parent.is_some() { 100 } else { 0 }, parent);
            records.extend(turn[..2].to_vec());
            // omp ends the open calls of a fork with results of its own.
            let mut result = turn[2].clone();
            result["id"] = json!(format!("result-{session}"));
            records.push(result);
            home.write(&Omp.path(ends[usize::from(parent.is_some())]), &records)?;
        }
        let report = home.scan("open call")?;
        assert_eq!(report.omp.tool_calls, 1);
        assert_eq!(report.omp.failed_tool_calls, 1);
        assert_eq!(report.coverage.unmatched_tool_results, 0);
    }
    Ok(())
}

#[test]
fn records_with_the_same_id_or_text_in_other_sessions_are_no_copies() -> TestResult {
    let home = Home::new()?;
    for (session, second) in [("a", 0), ("b", 1000)] {
        // omp makes short IDs that are only unique in one session.
        let mut records = Omp.header(session, second, None);
        for (index, mut record) in Omp
            .turn("same", second + 1, "fix it", 1)
            .into_iter()
            .enumerate()
        {
            record["id"] = json!(format!("id-{index}"));
            records.push(record);
        }
        home.write(&Omp.path(session), &records)?;
    }
    check(Omp, &home.scan("same IDs")?, 2, 2, "same IDs");

    // Without an ID nothing shows that a record is a copy.
    let home = Home::new()?;
    for session in ["a", "b"] {
        let mut records = Pi.header(session, 0, None);
        for mut record in Pi.turn("same", 1, "fix it", 1) {
            record.as_object_mut().ok_or("record")?.remove("id");
            records.push(record);
        }
        home.write(&Pi.path(session), &records)?;
    }
    check(Pi, &home.scan("no IDs")?, 2, 2, "no IDs");
    Ok(())
}

// A project scan can't count a copy in a session of another project.
#[test]
fn a_fork_in_another_project_keeps_its_copies_in_a_project_scan() -> TestResult {
    let home = Home::new()?;
    let turn = Omp.turn("a", 10, "go", 1);
    let mut fork = Omp.header("b", 100, Some("a"));
    fork[0]["cwd"] = json!("/work/fork");
    fork.extend(turn.clone());
    home.write(&Omp.path("b"), &fork)?;
    let mut original = Omp.header("a", 0, None);
    original.extend(turn);
    home.write(&Omp.path("a"), &original)?;
    let end = END.parse()?;
    for directory in ["/work/demo", "/work/fork"] {
        let scope = Scope::Dir(directory.into());
        let fresh = scan::scan_scoped(home.0.path(), end, &scope)?;
        assert_eq!(fresh.omp.tasks, 1, "{directory}");
        let cached = scan::scan_cached(home.0.path(), end, &scope)?;
        assert_eq!(cached.omp, fresh.omp, "{directory}");
    }
    assert_eq!(home.scan("both projects")?.omp.tasks, 1);
    Ok(())
}

/// The path and the records of a subagent that starts with a copy of `copied` and
/// then has a request from its agent.
fn subagent(agent: Agent, name: &str, second: usize, copied: &[Value]) -> (String, Vec<Value>) {
    let mut records = agent.header(name, second, None);
    records.extend(agent.copy(copied, name, second));
    records.extend(agent.turn(name, second + 1, "from the agent", 9));
    let mut path = agent.path(name);
    match agent {
        Claude | ClaudeSdk => {
            path = format!(".claude/projects/-work-demo/a/subagents/{name}.jsonl");
            for record in &mut records {
                record["isSidechain"] = json!(true);
            }
        }
        Codex => {
            records[0]["payload"]["source"] =
                json!({"subagent": {"thread_spawn": {"parent_thread_id": uuid("a", 0)}}});
            records[0]["payload"]["forked_from_id"] = json!(uuid("a", 0));
        }
        Pi => records[0]["parentToolCallId"] = json!("call"),
        Omp => {
            // Only the folder of its session says what it is.
            let session = "2026-01-10T00-00-00-000Z_019b0000-0000-7000-8000-000000000001";
            path = format!(".omp/agent/sessions/-work-demo/{session}/{name}.jsonl");
        }
    }
    (path, records)
}

// Regression: A subagent that started with a copy of the session took its requests,
// which count as no task there.
#[test]
fn a_subagent_never_takes_the_requests_of_a_person() -> TestResult {
    for agent in AGENTS {
        // The subagent starts before or after the fork, and its name comes first or last.
        for (name, second) in [("0", 100), ("z", 100), ("0", 300), ("z", 300)] {
            let what = format!("{agent:?}: subagent {name} at {second}");
            let home = Home::new()?;
            let mut original = agent.header("a", 0, None);
            original.extend(agent.turn("a", 10, "go", 1));
            original.extend(agent.turn("a", 20, "go", 2));
            let copied = &original[usize::from(matches!(agent, Pi | Omp))..];
            let (path, records) = subagent(agent, name, second, copied);
            home.write(&path, &records)?;
            home.write(&agent.path("a"), &original)?;
            let tasks = |name: &str| -> Result<_, Box<dyn std::error::Error>> {
                let report = home.scan(name)?;
                let counts = agent.counts(&report);
                Ok((counts.tasks, counts.tool_calls))
            };
            // What the agent asked is a task in no file.
            assert_eq!(tasks("original")?, (2, 3), "{what}");
            let mut fork = agent.header("b", 200, Some("a"));
            fork.extend(agent.copy(copied, "b", 200));
            fork.extend(agent.turn("b", 210, "go on", 3));
            home.write(&agent.path("b"), &fork)?;
            assert_eq!(tasks("fork")?, (3, 4), "{what}");
            fs::remove_file(home.0.path().join(agent.path("a")))?;
            assert_eq!(tasks("original gone")?, (3, 4), "{what}");
        }
    }
    Ok(())
}

// Regression: A file that the scan leaves out still took the records of its forks.
#[test]
fn a_file_that_is_left_out_takes_no_records() -> TestResult {
    let end = END.parse()?;
    let demo = Scope::Dir("/work/demo".into());
    for agent in AGENTS {
        let home = Home::new()?;
        let mut original = agent.header("a", 0, None);
        original.extend(agent.turn("a", 10, "go", 1));
        let copied = &original[usize::from(matches!(agent, Pi | Omp))..];
        let mut fork = agent.header("b", 100, Some("a"));
        fork.extend(agent.copy(copied, "b", 100));
        fork.extend(agent.turn("b", 110, "go on", 2));
        home.write(&agent.path("b"), &fork)?;
        // A scan of one project skips a file with a record that is too large.
        let mut large = original.clone();
        large.push(json!({"type": "large", "timestamp": at(90), "data": "x".repeat(17 << 20)}));
        home.write(&agent.path("a"), &large)?;
        for _ in 0..2 {
            let fresh = scan::scan_scoped(home.0.path(), end, &demo)?;
            assert_eq!(agent.counts(&fresh).tasks, 2, "{agent:?}: large record");
            let cached = scan::scan_cached(home.0.path(), end, &demo)?;
            assert_eq!(cached.projects, fresh.projects, "{agent:?}: large record");
        }

        // The store still knows the original from the scan before.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            home.write(&agent.path("a"), &original)?;
            check(agent, &home.scan("readable")?, 2, 2, "readable");
            let path = home.0.path().join(agent.path("a"));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
            // An administrator can read it anyway.
            if fs::File::open(&path).is_err() {
                check(agent, &home.scan("unreadable")?, 2, 1, "unreadable");
            }
        }
    }
    Ok(())
}

// Regression: Files were only compared if their first four records were the same.
#[test]
fn copies_are_found_after_a_compaction_and_after_new_records() -> TestResult {
    for agent in [Claude, ClaudeSdk, Pi, Omp] {
        let home = Home::new()?;
        let mut original = agent.header("a", 0, None);
        original.extend(agent.turn("a", 10, "go", 1));
        original.extend(agent.turn("a", 20, "go", 2));
        home.write(&agent.path("a"), &original)?;
        let mut fork = agent.header("b", 100, Some("a"));
        // What an agent or a hook notes at the start of a session.
        fork.extend((0..6).map(|index| {
            json!({"type": "attachment", "uuid": uuid("b", 500 + index),
                "id": format!("n{index}"), "timestamp": at(100), "sessionId": "b",
                "cwd": "/work/demo"})
        }));
        let copied = &original[usize::from(matches!(agent, Pi | Omp))..];
        fork.extend(agent.copy(copied, "b", 100));
        fork.extend(agent.turn("b", 110, "go on", 3));
        home.write(&agent.path("b"), &fork)?;
        check(agent, &home.scan("new records")?, 3, 2, "new records");
    }

    for agent in [Claude, ClaudeSdk] {
        // The fork starts with the compaction, or right after it.
        for skipped in [0, 1] {
            let home = Home::new()?;
            let mut original = agent.turn("a", 10, "go", 1);
            original.extend(agent.turn("a", 20, "go", 2));
            let before = original.len();
            original.push(json!({"type": "system", "subtype": "compact_boundary",
                "uuid": uuid("a", 30), "timestamp": at(30), "sessionId": "a",
                "cwd": "/work/demo", "content": "Conversation compacted"}));
            original.extend(agent.turn("a", 40, "go", 3));
            home.write(&agent.path("a"), &original)?;
            let mut fork = agent.copy(&original[before + skipped..], "b", 100);
            fork.extend(agent.turn("b", 110, "go on", 4));
            home.write(&agent.path("b"), &fork)?;
            check(agent, &home.scan("compaction")?, 4, 2, "compaction");
        }
    }
    Ok(())
}

// Regression: The copied records of a session in another directory stopped the scan.
#[test]
fn copies_from_another_directory_dont_decide_the_scope() -> TestResult {
    let end = END.parse()?;
    let move_to = |directory: &str, records: Vec<Value>| -> Result<Vec<Value>, serde_json::Error> {
        let text = serde_json::to_string(&records)?;
        serde_json::from_str(&text.replace("/work/demo", directory))
    };
    for agent in [Codex, ClaudeSdk] {
        let home = Home::new()?;
        // Counts the requests in one directory, with the local store and without.
        let scan = |directory: &str, requests: u64, name: &str| -> TestResult {
            let scope = Scope::Dir(directory.into());
            let fresh = scan::scan_scoped(home.0.path(), end, &scope)?;
            let cached = scan::scan_cached(home.0.path(), end, &scope)?;
            assert_eq!(cached.projects, fresh.projects, "{agent:?}: {name}");
            assert_eq!(cached.coverage, fresh.coverage, "{agent:?}: {name}");
            assert_eq!(cached.codex, fresh.codex, "{agent:?}: {name}");
            assert_eq!(cached.claude, fresh.claude, "{agent:?}: {name}");
            check(agent, &fresh, requests, u32::from(requests > 0), name);
            Ok(())
        };
        let mut original = agent.header("a", 0, None);
        original.extend(agent.turn("a", 10, "go", 1));
        original.extend(agent.turn("a", 20, "go", 2));
        let original = move_to("/work/other", original)?;
        let mut fork = agent.header("b", 100, Some("a"));
        fork.extend(agent.copy(&original, "b", 100));
        home.write(&agent.path("b"), &fork)?;
        scan("/work/demo", 0, "nothing new in the fork")?;
        fork.extend(agent.turn("b", 110, "go on", 3));
        home.write(&agent.path("b"), &fork)?;
        scan("/work/demo", 1, "the fork alone")?;
        home.write(&agent.path("a"), &original)?;
        scan("/work/demo", 1, "the fork")?;
        fs::remove_file(home.0.path().join(agent.path("b")))?;
        scan("/work/other", 2, "the original")?;

        // A fork that goes on elsewhere keeps that work to itself.
        fork.extend(move_to("/work/other", agent.turn("b", 120, "there", 4))?);
        home.write(&agent.path("b"), &fork)?;
        scan("/work/demo", 1, "the fork moved")?;
        fork.extend(agent.turn("b", 130, "back", 5));
        home.write(&agent.path("b"), &fork)?;
        scan("/work/demo", 2, "the fork came back")?;

        // The same move in a session that is no fork still stops the scan.
        let mut moved = agent.header("c", 200, None);
        moved.extend(agent.turn("c", 210, "here", 1));
        moved.extend(move_to("/work/other", agent.turn("c", 220, "there", 2))?);
        home.write(&agent.path("c"), &moved)?;
        let scope = Scope::Dir("/work/demo".into());
        assert!(scan::scan_scoped(home.0.path(), end, &scope).is_err());
        assert!(scan::scan_cached(home.0.path(), end, &scope).is_err());
    }

    // The first header decides, also if the copies come from the project itself.
    let home = Home::new()?;
    let mut fork = move_to("/work/other", Codex.header("b", 100, None))?;
    fork.extend(Codex.header("a", 100, None));
    fork.extend(Codex.turn("a", 10, "go", 1));
    home.write(&Codex.path("b"), &fork)?;
    let report = scan::scan_scoped(home.0.path(), end, &Scope::Dir("/work/demo".into()))?;
    assert_eq!(report.codex.tasks, 0);
    assert_eq!(report.coverage.outside_scope_files, 1);
    // A fork is also known by the second header alone.
    let report = scan::scan_scoped(home.0.path(), end, &Scope::Dir("/work/other".into()))?;
    assert_eq!(report.codex.tasks, 0);
    Ok(())
}

#[test]
fn copies_are_found_across_the_window_edge_and_large_records() -> TestResult {
    for agent in [Claude, Pi, Omp] {
        let home = Home::new()?;
        let mut early = agent.turn("a", 10, "before the window", 1);
        for record in &mut early {
            record["timestamp"] = json!("2025-12-20T00:00:00Z");
        }
        let mut shared = early;
        shared.extend(agent.turn("a", 20, "go", 2));
        let mut original = agent.header("a", 0, None);
        original.extend(shared.clone());
        let mut fork = agent.header("b", 100, Some("a"));
        fork.extend(agent.copy(&shared, "b", 100));
        fork.extend(agent.turn("b", 110, "go on", 3));
        home.write(&agent.path("a"), &original)?;
        home.write(&agent.path("b"), &fork)?;
        check(agent, &home.scan("window edge")?, 2, 2, "window edge");
    }

    let home = Home::new()?;
    let mut shared = Omp.turn("a", 10, "go", 1);
    shared.push(json!({"type": "custom", "id": "large", "timestamp": at(15),
        "data": "x".repeat(17 << 20)}));
    shared.extend(Omp.turn("a", 20, "go", 2));
    for (session, parent) in [("a", None), ("b", Some("a"))] {
        let mut records = Omp.header(session, 0, parent);
        records.extend(shared.clone());
        home.write(&Omp.path(session), &records)?;
    }
    let report = home.scan("large record")?;
    assert_eq!((report.omp.tasks, report.omp.tool_calls), (2, 2));
    Ok(())
}

#[test]
fn a_compressed_codex_original_keeps_its_records() -> TestResult {
    let home = Home::new()?;
    let mut original = Codex.header("a", 0, None);
    original.extend(Codex.turn("a", 10, "go", 1));
    let mut fork = Codex.header("b", 100, Some("a"));
    fork.extend(Codex.copy(&original, "b", 100));
    fork.extend(Codex.turn("b", 110, "go on", 2));
    home.write(&Codex.path("a"), &original)?;
    home.write(&Codex.path("b"), &fork)?;
    check(Codex, &home.scan("plain")?, 2, 2, "plain");
    let path = home.0.path().join(Codex.path("a"));
    let packed = ruzstd::encoding::compress_to_vec(
        &fs::read(&path)?[..],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    fs::write(path.with_extension("jsonl.zst"), packed)?;
    // Both files exist while Codex compresses a session.
    check(Codex, &home.scan("both")?, 2, 2, "both");
    fs::remove_file(path)?;
    check(Codex, &home.scan("compressed")?, 2, 2, "compressed");
    Ok(())
}

// Regression: Work of a fork counted nowhere if no directory came before it.
#[test]
fn the_header_of_a_codex_fork_decides_after_the_last_copy() -> TestResult {
    let end = END.parse()?;
    let scope = Scope::Dir("/work/demo".into());
    // IDs of Codex start with their time in milliseconds.
    let timed = |millisecond: i64, number: usize| {
        let time = format!("{:012x}", 1_768_003_200_000 + millisecond);
        format!("{}-{}-7000-8000-{number:012x}", &time[..8], &time[8..])
    };
    let fork_with = |ids: Option<i64>, delay_ms: i64, turn_context: Option<usize>| -> TestResult {
        let home = Home::new()?;
        let mut original = Codex.header("a", 0, None);
        original.extend(Codex.turn("a", 10, "go", 1));
        for record in &mut original {
            if !record["payload"]["cwd"].is_null() {
                record["payload"]["cwd"] = json!("/work/other");
            }
            if ids.is_some() && !record["payload"]["turn_id"].is_null() {
                record["payload"]["turn_id"] = json!(timed(10_000, 1));
            }
        }
        let mut fork = Codex.header("b", 100, Some("a"));
        fork.extend(Codex.copy(&original, "b", 100));
        let mut own = Codex.turn("b", 100, "go on", 2);
        let context = own.remove(1);
        if let Some(place) = turn_context {
            own.insert(place, context);
        }
        for record in &mut own {
            let time = chrono::DateTime::parse_from_rfc3339(&at(100))?;
            let time = time + chrono::Duration::milliseconds(delay_ms);
            record["timestamp"] = json!(time.to_rfc3339());
            if let Some(after) = ids.filter(|_| !record["payload"]["turn_id"].is_null()) {
                record["payload"]["turn_id"] = json!(timed(100_000 + after, 2));
            }
        }
        if ids.is_some() {
            fork[0]["payload"]["id"] = json!(timed(100_000, 0));
        }
        let unclear = ids.is_none() && delay_ms < 5_000;
        let left_out = own.len() as u64;
        fork.extend(own);
        home.write(&Codex.path("b"), &fork)?;
        let name = format!("{ids:?} {delay_ms} {turn_context:?}");
        let fresh = scan::scan_scoped(home.0.path(), end, &scope)?;
        let cached = scan::scan_cached(home.0.path(), end, &scope)?;
        assert_eq!(cached.codex, fresh.codex, "{name}");
        assert_eq!(cached.projects, fresh.projects, "{name}");
        assert_eq!(cached.coverage, fresh.coverage, "{name}");
        let left_out = if unclear { left_out } else { 0 };
        assert_eq!(fresh.coverage.unattributed_records, left_out, "{name}");
        check(
            Codex,
            &fresh,
            u64::from(!unclear),
            u32::from(!unclear),
            &name,
        );
        Ok(())
    };
    // After the request, or not at all.
    for turn_context in [Some(2), None] {
        // By the time of the records, and by the ID of a turn right after the fork.
        fork_with(None, 10_000, turn_context)?;
        fork_with(Some(20), 20, turn_context)?;
    }
    // Nothing shows whose records these are.
    fork_with(None, 3_000, None)
}

// Regression: The outcome was lost if only the file of a subagent had it.
#[test]
fn a_call_counts_in_the_file_that_has_its_result() -> TestResult {
    let mut turn = Claude.turn("a", 10, "go", 1);
    // Claude Code writes one answer as several records, each with all its tokens.
    let mut text = turn[1].clone();
    text["uuid"] = json!(uuid("a", 50));
    text["message"]["content"] = json!([{"type": "text", "text": "I start."}]);
    turn.insert(1, text);
    let home = Home::new()?;
    let mut worker = turn.clone();
    for record in &mut worker {
        record["isSidechain"] = json!(true);
    }
    let path = ".claude/projects/-work-demo/a/subagents/agent-1.jsonl";
    home.write(path, &worker)?;
    let mut fork = turn[..3].to_vec();
    fork.extend(Claude.turn("b", 100, "go on", 2));
    home.write(&Claude.path("b"), &fork)?;
    check(Claude, &home.scan("result")?, 2, 2, "result");
    Ok(())
}

// Regression: Files were not compared if their first ID came late.
#[test]
fn claude_copies_are_found_after_a_large_start() -> TestResult {
    let home = Home::new()?;
    let mut original =
        vec![json!({"type": "file-history-snapshot", "snapshot": "x".repeat(1_500_000)})];
    original.extend(Claude.turn("a", 10, "go", 1));
    let mut fork = original.clone();
    fork.extend(Claude.turn("b", 100, "go on", 2));
    home.write(&Claude.path("a"), &original)?;
    home.write(&Claude.path("b"), &fork)?;
    check(Claude, &home.scan("large start")?, 2, 2, "large start");
    Ok(())
}
