#![allow(clippy::unwrap_used)]

use gentrail_local::{analysis, history::History, scope::Scope};
use hegel::{TestCase, generators as gs};
use serde_json::json;
use std::{collections::BTreeMap, fs};

fn tool(
    records: &mut Vec<String>,
    index: usize,
    name: &str,
    input: serde_json::Value,
    failed: Option<bool>,
    output: &str,
) {
    let id = format!("synthetic-{index}");
    records.push(json!({"type":"message","timestamp":"2026-01-10T00:00:00Z",
        "message":{"role":"assistant","content":[{"type":"toolCall","id":id,"name":name,"arguments":input}]}}).to_string());
    let mut message =
        json!({"role":"toolResult","toolCallId":id,"content":[{"type":"text","text":output}]});
    if let Some(failed) = failed {
        message["isError"] = json!(failed);
    }
    records.push(
        json!({"type":"message","timestamp":"2026-01-10T00:00:01Z","message":message}).to_string(),
    );
}

fn observed(result: &analysis::Analysis) -> BTreeMap<String, u32> {
    result
        .recommendations
        .iter()
        .map(|item| {
            assert!(item.reason().len() <= 64);
            assert_eq!(item.evidence.len(), item.sessions as usize);
            let listed: u64 = item.evidence.iter().map(|row| row.count).sum();
            assert_eq!(listed, item.count);
            assert!(item.sessions >= 2);
            (item.id.clone(), item.sessions)
        })
        .collect()
}

#[hegel::test]
fn nix_recovery_counts_only_matching_repeated_failures_and_survives_cache(tc: TestCase) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root).unwrap();
    let sessions = tc.draw(gs::integers::<u32>().min_value(2).max_value(7));
    let episodes = tc.draw(gs::integers::<u64>().min_value(1).max_value(3));
    let failures = tc.draw(gs::integers::<usize>().min_value(2).max_value(4));
    let shell_wrapper = tc.draw(gs::integers::<u8>().max_value(1)) != 0;
    let command = "cargo test --test private-target-canary";
    for session in 0..sessions {
        let mut records = Vec::new();
        let mut index = 0;
        for _ in 0..episodes {
            for _ in 0..failures {
                tool(
                    &mut records,
                    index,
                    "bash",
                    json!({"command":command}),
                    Some(true),
                    "private-failure-canary",
                );
                index += 1;
            }
            let recovery = if shell_wrapper {
                format!(
                    "nix develop --offline .#private-shell-canary --command bash -lc '{command}'"
                )
            } else {
                format!("nix develop --offline .#private-shell-canary -c {command}")
            };
            tool(
                &mut records,
                index,
                "bash",
                json!({"command":recovery}),
                Some(false),
                "private-success-canary",
            );
            index += 1;
        }
        fs::write(
            root.join(format!("private-{session}.jsonl")),
            records.join("\n"),
        )
        .unwrap();
    }
    let end = "2026-02-01T00:00:00Z".parse().unwrap();
    let first = analysis::scan(home.path(), end, &Scope::User).unwrap();
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
    let item = first
        .recommendations
        .iter()
        .find(|item| item.id == "pi-recovery-nix-tests")
        .unwrap();
    assert_eq!(item.count, u64::from(sessions) * episodes);
    assert_eq!(item.sessions, sessions);
    assert_eq!(item.evidence.len(), sessions as usize);
    assert!(
        item.evidence
            .iter()
            .all(|evidence| evidence.count == episodes)
    );
    assert_eq!(item.title, "Run tests through the project Nix environment");
    assert!(
        item.action
            .starts_with("Run tests through the project's documented nix develop")
    );
    assert!(item.reason().contains("at least two failures"));
    assert!(
        !first
            .recommendations
            .iter()
            .any(|item| item.id == "pi-recovery-tests")
    );
    let batch = History::open(home.path())
        .unwrap()
        .pending("synthetic-export")
        .unwrap();
    for encoded in [
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&batch).unwrap(),
        fs::read(home.path().join(".gentrail/history.db")).unwrap(),
    ] {
        assert!(!encoded.windows(8).any(|window| window == b"private-"));
    }
    // Old cache entries must be reclassified without changing the public shape.
    let database = rusqlite::Connection::open(home.path().join(".gentrail/history.db")).unwrap();
    database.execute_batch("UPDATE sessions SET fingerprint='stale:' || fingerprint; UPDATE tool_events SET diagnostics=NULL;").unwrap();
    drop(database);
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
}

#[hegel::test]
fn nix_recovery_rejects_unmatched_targets_ambiguous_shells_and_broken_chains(tc: TestCase) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root).unwrap();
    let case = tc.draw(gs::integers::<u8>().max_value(12));
    let command = "cargo test --test private-target-canary";
    for session in 0..2 {
        let mut records = Vec::new();
        let failures = if case == 0 { 1 } else { 2 };
        for index in 0..failures {
            let failed_command = match case {
                6 => format!("nix develop -c {command}"),
                7 => format!("cd /private-first && {command}"),
                8 => format!("env PRIVATE_VALUE=first {command}"),
                9 if index == 1 => "go test ./private-other".into(),
                _ => command.into(),
            };
            tool(
                &mut records,
                index,
                "bash",
                json!({"command":failed_command}),
                Some(true),
                "private-output",
            );
        }
        match case {
            4 => tool(&mut records, 2, "edit", json!({"path":"private-edit"}), Some(false), "done"),
            5 => records.push(json!({"type":"message","timestamp":"2026-01-10T00:00:01Z","message":{"role":"user","content":[{"type":"text","text":"Start another task"}]}}).to_string()),
            _ => {}
        }
        let recovery = match case {
            1 => "nix develop -c cargo test --test private-other".into(),
            7 => format!("nix develop -c bash -c 'cd /private-second && {command}'"),
            8 => format!("nix develop -c env PRIVATE_VALUE=second {command}"),
            10 => format!("nix develop -c bash -c '{command} || true'"),
            11 => format!("nix develop -c {command} --no-run"),
            12 => command.into(),
            _ => format!("nix develop -c {command}"),
        };
        tool(
            &mut records,
            3,
            "bash",
            json!({"command":recovery}),
            if case == 3 { None } else { Some(case == 2) },
            "private-output",
        );
        fs::write(
            root.join(format!("private-{session}.jsonl")),
            records.join("\n"),
        )
        .unwrap();
    }
    let end = "2026-02-01T00:00:00Z".parse().unwrap();
    let first = analysis::scan(home.path(), end, &Scope::User).unwrap();
    assert!(
        !first
            .recommendations
            .iter()
            .any(|item| item.id == "pi-recovery-nix-tests")
    );
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
}

#[hegel::test]
fn repeated_context_requires_large_identical_results_and_inputs_without_interruption(tc: TestCase) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root).unwrap();
    let sessions = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(8));
    let size = tc.draw(gs::integers::<usize>().min_value(16383).max_value(16385));
    let mut expected = BTreeMap::<String, u32>::new();
    for (session, bits) in sessions.into_iter().enumerate() {
        let search = bits & 1 != 0;
        let output_changed = bits & 2 != 0;
        let input_changed = bits & 4 != 0;
        let edited = bits & 8 != 0;
        let failed = bits & 16 != 0;
        let unknown = bits & 32 != 0;
        let human_request = bits & 64 != 0;
        let name = if search { "search" } else { "read" };
        let output = format!("private-output-canary{}", "x".repeat(size - 21));
        assert_eq!(output.len(), size);
        // The name of a read file is stored. The folders around it never are.
        let input = json!({"path":format!("private-dir/file-{session}")});
        let second_input = if input_changed {
            json!({"path":"private-dir/different"})
        } else {
            input.clone()
        };
        let mut records = Vec::new();
        tool(&mut records, 0, name, input, Some(false), &output);
        if edited {
            tool(
                &mut records,
                1,
                "edit",
                json!({"path":"private-edit-path"}),
                Some(false),
                "done",
            );
        }
        if human_request {
            records.push(json!({"type":"message","timestamp":"2026-01-10T00:00:01Z",
                "message":{"role":"user","content":[{"type":"text","text":"Read it again for a new question"}]}}).to_string());
        }
        let second_output = if output_changed {
            output.replace('x', "y")
        } else {
            output.clone()
        };
        tool(
            &mut records,
            2,
            name,
            second_input,
            (!unknown).then_some(failed),
            &second_output,
        );
        fs::write(
            root.join(format!("private-session-{session}.jsonl")),
            records.join("\n"),
        )
        .unwrap();
        if size >= 16384
            && !output_changed
            && !input_changed
            && !edited
            && !failed
            && !unknown
            && !human_request
        {
            let id = if search {
                "pi-context-repeated-search"
            } else {
                "pi-context-repeated-read"
            };
            *expected.entry(id.into()).or_default() += 1;
        }
    }
    expected.retain(|_, count| *count >= 2);
    let end = "2026-02-01T00:00:00Z".parse().unwrap();
    let first = analysis::scan(home.path(), end, &Scope::User).unwrap();
    assert_eq!(observed(&first), expected);
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
    assert!(
        first
            .recommendations
            .iter()
            .all(|item| item.goal() == analysis::Goal::Cost)
    );
    let batch = History::open(home.path())
        .unwrap()
        .pending("synthetic-export")
        .unwrap();
    for encoded in [
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&batch).unwrap(),
        fs::read(home.path().join(".gentrail/history.db")).unwrap(),
    ] {
        assert!(!encoded.windows(8).any(|window| window == b"private-"));
    }
    // Present old cache entries must not suppress the new sequence categories.
    let database = rusqlite::Connection::open(home.path().join(".gentrail/history.db")).unwrap();
    database.execute_batch("UPDATE sessions SET fingerprint='stale:' || fingerprint; UPDATE tool_events SET diagnostics=NULL;").unwrap();
    drop(database);
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
}

fn wrapped(command: &str, variant: u8) -> String {
    match variant % 5 {
        0 => command.into(),
        1 if command.contains("&&") => {
            format!("nix develop --offline .#dev --command bash -c '{command}'")
        }
        1 => format!("nix develop --offline .#dev --command {command}"),
        2 => format!("nix develop .#dev -c bash -lc 'cd /private-project && {command}'"),
        3 => format!("bash -c 'export SYNTHETIC_ENV=private-value; {command}'"),
        _ => format!("env SYNTHETIC_ENV=private-value {command}"),
    }
}

#[hegel::test]
fn retry_and_recovery_sequences_agree_with_changed_invocations_not_failure_counts(tc: TestCase) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root).unwrap();
    let sessions = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(8));
    let variant = tc.draw(gs::integers::<u8>());
    let mut expected = BTreeMap::<String, u32>::new();
    for (session, bits) in sessions.into_iter().enumerate() {
        let failures = usize::from(bits & 3) + 1;
        let changed_each_time = bits & 4 != 0;
        let changed_recovery = bits & 8 != 0;
        let recovered = bits & 16 != 0;
        let unknown = bits & 32 != 0;
        let mut records = Vec::new();
        for index in 0..failures {
            let target = if changed_each_time { index } else { 0 };
            tool(
                &mut records,
                index,
                "bash",
                json!({"command":wrapped(&format!("synthetic-tool --target={target}"),variant)}),
                Some(true),
                "synthetic failure",
            );
        }
        if recovered {
            let target = if changed_recovery {
                failures
            } else if changed_each_time {
                failures - 1
            } else {
                0
            };
            tool(
                &mut records,
                failures,
                "bash",
                json!({"command":wrapped(&format!("synthetic-tool --target={target}"),variant)}),
                (!unknown).then_some(false),
                "synthetic success",
            );
        }
        fs::write(
            root.join(format!("private-{session}.jsonl")),
            records.join("\n"),
        )
        .unwrap();
        if failures >= 3 && !changed_each_time {
            *expected.entry("pi-unchanged-retries".into()).or_default() += 1;
            if recovered && changed_recovery && !unknown {
                *expected
                    .entry("pi-recovery-shell-retries".into())
                    .or_default() += 1;
            }
        }
    }
    expected.retain(|_, count| *count >= 2);
    let end = "2026-02-01T00:00:00Z".parse().unwrap();
    let first = analysis::scan(home.path(), end, &Scope::User).unwrap();
    assert_eq!(observed(&first), expected);
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
    assert!(
        !String::from_utf8_lossy(&fs::read(home.path().join(".gentrail/history.db")).unwrap())
            .contains("synthetic-tool")
    );
}

#[hegel::test]
fn wrapped_successes_preserve_positive_workflows_without_promoting_decoys(tc: TestCase) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root).unwrap();
    let sessions = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(8));
    let variant = tc.draw(gs::integers::<u8>());
    let mut expected = BTreeMap::<String, u32>::new();
    for (session, bits) in sessions.into_iter().enumerate() {
        let decoy = bits & 1 != 0;
        let failed = bits & 2 != 0;
        let kind = (bits >> 2) % 3;
        let mut records = Vec::new();
        let (command, suffix) = match kind {
            0 => {
                tool(
                    &mut records,
                    0,
                    "read",
                    json!({"path":"private-path"}),
                    Some(false),
                    "content",
                );
                tool(
                    &mut records,
                    1,
                    "edit",
                    json!({"path":"private-path"}),
                    Some(false),
                    "done",
                );
                tool(
                    &mut records,
                    2,
                    "search",
                    json!({"query":"private-symbol"}),
                    Some(false),
                    "match",
                );
                ("cargo test", "workflow-edit-test")
            }
            1 => ("cargo fmt && cargo test", "workflow-format-test"),
            _ => (
                "go generate ./... && go test ./...",
                "workflow-generate-test",
            ),
        };
        let command = if decoy {
            match tc.draw(gs::integers::<u8>().max_value(5)) {
                0 => format!("echo {command}"),
                1 => format!("{command} --help"),
                2 => format!("{command}; true"),
                3 => format!("{command} || true"),
                4 => "cargo fmt '&&' cargo test".into(),
                _ => "cargo fmt # && cargo test".into(),
            }
        } else {
            command.into()
        };
        tool(
            &mut records,
            3,
            "bash",
            json!({"command":wrapped(&command,variant)}),
            Some(failed),
            "synthetic result",
        );
        fs::write(
            root.join(format!("private-{session}.jsonl")),
            records.join("\n"),
        )
        .unwrap();
        if !decoy && !failed {
            *expected.entry(format!("pi-{suffix}")).or_default() += 1;
        }
    }
    expected.retain(|_, count| *count >= 2);
    let end = "2026-02-01T00:00:00Z".parse().unwrap();
    let first = analysis::scan(home.path(), end, &Scope::User).unwrap();
    assert_eq!(observed(&first), expected);
    assert_eq!(
        first,
        analysis::scan(home.path(), end, &Scope::User).unwrap()
    );
}

/// The shared rule: the same tool with the same input fails 3 or more times in a
/// row. Another call or a success ends the run, and a run counts once.
#[test]
fn unchanged_retries_follow_the_shared_rule() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/repeat_loops.json")).unwrap();
    let mut wrong = Vec::new();
    for case in cases {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(".pi/agent/sessions");
        fs::create_dir_all(&root).unwrap();
        let mut records = Vec::new();
        for (index, call) in case["calls"].as_array().unwrap().iter().enumerate() {
            if let Some(text) = call["request"].as_str() {
                records.push(
                    json!({"type":"message","timestamp":"2026-01-10T00:00:01Z",
                    "message":{"role":"user","content":[{"type":"text","text":text}]}})
                    .to_string(),
                );
                continue;
            }
            let outcome = call["outcome"].as_str().unwrap();
            tool(
                &mut records,
                index,
                call["tool"].as_str().unwrap(),
                call["input"].clone(),
                (outcome != "unknown").then_some(outcome == "failed"),
                "synthetic output",
            );
        }
        // A suggestion needs two sessions, so the same calls run twice.
        for session in 0..2 {
            fs::write(
                root.join(format!("session-{session}.jsonl")),
                records.join("\n"),
            )
            .unwrap();
        }
        let end = "2026-02-01T00:00:00Z".parse().unwrap();
        let found = analysis::scan(home.path(), end, &Scope::User)
            .unwrap()
            .recommendations
            .iter()
            .find(|item| item.id == "pi-unchanged-retries")
            .map_or(0, |item| item.count);
        let expected = 2 * case["loops"].as_u64().unwrap();
        if found != expected {
            wrong.push(format!("{}: {found}, want {expected}", case["name"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
