mod support;
use std::fs;
use std::process::Command;

use gentrail_local::scan;
use serde_json::{Value, json};

#[test]
fn synthetic_session_signals_are_deterministic_private_and_session_local()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root)?;
    fs::write(
        root.join("one.jsonl"),
        include_bytes!("fixtures/frustration.jsonl"),
    )?;
    // Separate sessions must not share the previous prompt, abort clock or streak.
    fs::write(root.join("two.jsonl"), b"{\"type\":\"message\",\"timestamp\":\"2026-01-10T00:00:03Z\",\"message\":{\"role\":\"user\",\"content\":\"Explain the result\"}}\n")?;
    let invoke = || {
        Command::new(support::gentrail_bin())
            .args(["scan", "--json", "--home"])
            .arg(home.path())
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()
    };
    let first = invoke()?;
    let second = invoke()?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let report: Value = serde_json::from_slice(&first.stdout)?;
    assert_eq!(
        report["pi"]["frustration"],
        json!({
            "correction_turns":0, "repeated_prompts":1, "rapid_aborts":1, "tool_failure_streaks":1
        })
    );
    assert_eq!(report["pi"]["retry_loops"], 0);
    assert_eq!(report["pi"]["failed_tool_calls"], 3);
    let output = String::from_utf8(first.stdout)?;
    assert!(!output.contains("synthetic-private-canary"));
    assert!(!output.contains(home.path().to_string_lossy().as_ref()));
    Ok(())
}

#[test]
fn source_adapters_only_score_canonical_user_turns_and_explicit_aborts()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    for (path, events) in [
        (
            ".claude/projects/test/session.jsonl",
            vec![
                json!({"type":"user","timestamp":"2026-01-10T00:00:00Z","message":{"content":"I asked for a small change"}}),
                json!({"type":"user","timestamp":"2026-01-10T00:00:01Z","isMeta":true,"message":{"content":"I asked for a small change"}}),
                json!({"type":"user","timestamp":"2026-01-10T00:00:02Z","message":{"content":[{"type":"text","text":"I asked for a small change"}]}}),
                json!({"type":"user","timestamp":"2026-01-10T00:00:03Z","message":{"content":"[Request interrupted by user]"}}),
            ],
        ),
        (
            ".codex/sessions/session.jsonl",
            vec![
                json!({"type":"event_msg","timestamp":"2026-01-10T00:00:00Z","payload":{"type":"user_message","message":"No, try again"}}),
                // Mirrored response_item user messages must not double count.
                json!({"type":"response_item","timestamp":"2026-01-10T00:00:00Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"No, try again"}]}}),
                json!({"type":"event_msg","timestamp":"2026-01-10T00:00:01Z","payload":{"type":"user_message","message":"No, try again"}}),
                json!({"type":"event_msg","timestamp":"2026-01-10T00:00:02Z","payload":{"type":"turn_aborted"}}),
            ],
        ),
        (
            ".omp/agent/sessions/session.jsonl",
            vec![
                json!({"type":"message","timestamp":"2026-01-10T00:00:00Z","message":{"role":"user","content":"Actually, fix only the typo"}}),
                json!({"type":"message","timestamp":"2026-01-10T00:00:01Z","message":{"role":"user","content":"Actually, fix only the typo"}}),
                json!({"type":"message","timestamp":"2026-01-10T00:00:02Z","message":{"role":"assistant","stopReason":"aborted","content":[]}}),
            ],
        ),
        (
            ".gemini/antigravity-cli/conversations/session.jsonl",
            vec![
                json!({"type":14,"status":3,"metadata":{"createdAt":"2026-01-10T00:00:00Z"},"userInput":{"query":"You misunderstood the request"}}),
                json!({"type":14,"status":3,"metadata":{"createdAt":"2026-01-10T00:00:01Z"},"userInput":{"query":"You misunderstood the request"}}),
            ],
        ),
    ] {
        let path = home.path().join(path);
        fs::create_dir_all(path.parent().ok_or("missing fixture parent")?)?;
        let bytes = events
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()?
            .join("\n");
        fs::write(path, bytes)?;
    }
    let report = scan::scan(home.path(), "2026-02-01T00:00:00Z".parse()?)?;
    for signals in [
        &report.claude.frustration,
        &report.codex.frustration,
        &report.omp.frustration,
        &report.agy.frustration,
    ] {
        assert_eq!(signals.correction_turns, 0);
        assert_eq!(signals.repeated_prompts, 1);
    }
    assert_eq!(report.claude.frustration.rapid_aborts, 1);
    assert_eq!(report.codex.frustration.rapid_aborts, 1);
    assert_eq!(report.omp.frustration.rapid_aborts, 1);
    assert_eq!(report.agy.frustration.rapid_aborts, 0);
    Ok(())
}

#[test]
fn scope_and_unknown_gaps_do_not_fabricate_repetition_or_streaks()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let root = home.path().join(".pi/agent/sessions");
    fs::create_dir_all(&root)?;
    let fixture = include_str!("fixtures/frustration.jsonl");
    let mut events = fixture
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let mut event: Value = serde_json::from_str(line)?;
            if index == 8 {
                event["message"]
                    .as_object_mut()
                    .ok_or("missing message")?
                    .remove("isError");
            }
            Ok(serde_json::to_string(&event)?)
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    fs::write(
        root.join("inside.jsonl"),
        format!(
            "{}\n{}",
            json!({"type":"session","cwd":"/synthetic/project"}),
            events.join("\n")
        ),
    )?;
    fs::write(
        root.join("outside.jsonl"),
        format!(
            "{}\n{fixture}",
            json!({"type":"session","cwd":"/synthetic/other"})
        ),
    )?;
    let report = scan::scan_scoped(
        home.path(),
        "2026-02-01T00:00:00Z".parse()?,
        &gentrail_local::scope::Scope::Dir("/synthetic/project".into()),
    )?;
    assert_eq!(report.pi.frustration.correction_turns, 0);
    assert_eq!(report.pi.frustration.repeated_prompts, 1);
    assert_eq!(report.pi.frustration.rapid_aborts, 1);
    assert_eq!(report.pi.frustration.tool_failure_streaks, 0);
    assert_eq!(report.coverage.invalid_records, 0);
    assert_eq!(report.coverage.unknown_tool_outcomes, 1);
    fs::remove_file(root.join("outside.jsonl"))?;
    events.insert(1, "malformed synthetic record".into());
    fs::write(
        root.join("inside.jsonl"),
        format!(
            "{}\n{}",
            json!({"type":"session","cwd":"/synthetic/project"}),
            events.join("\n")
        ),
    )?;
    let report = scan::scan(home.path(), "2026-02-01T00:00:00Z".parse()?)?;
    assert_eq!(report.pi.frustration.repeated_prompts, 0);
    assert_eq!(report.coverage.invalid_records, 1);
    assert!(
        scan::scan_scoped(
            home.path(),
            "2026-02-01T00:00:00Z".parse()?,
            &gentrail_local::scope::Scope::Dir("/synthetic/project".into())
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn native_unknown_outcomes_and_success_break_failure_streaks()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let root = home.path().join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&root)?;
    let events = [7, 7, 5, 7, 3, 7, 7, 7]
        .into_iter()
        .enumerate()
        .map(|(index, status)| {
            json!({"type":21, "status":status,
            "metadata":{"createdAt":"2026-01-10T00:00:00Z","toolCall":{
                "id":format!("call-{index}"),"name":"run_command","argumentsJson":"{}"}},
            "runCommand":{"exitCode":if status == 7 { 1 } else { 0 }}})
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(root.join("session.jsonl"), events)?;
    let report = scan::scan(home.path(), "2026-02-01T00:00:00Z".parse()?)?;
    assert_eq!(report.agy.failed_tool_calls, 6);
    assert_eq!(report.agy.frustration.tool_failure_streaks, 1);
    assert_eq!(report.coverage.unknown_tool_outcomes, 1);
    Ok(())
}

// Regression: Every message to a helper counted as a task, and could count as a repeated prompt.
#[allow(clippy::unwrap_used)]
#[test]
fn only_requests_from_a_person_are_tasks() -> Result<(), Box<dyn std::error::Error>> {
    let at = "2026-01-10T00:00:00Z";
    let omp = |text: &str, extra: Value| {
        let mut message = json!({"role":"user","content":[{"type":"text","text":text}]});
        message
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"type":"message","timestamp":at,"message":message})
    };
    let skill = |kind: &str, who: &str, details: Value| {
        json!({"type":"custom_message","timestamp":at,"customType":kind,"display":true,
            "attribution":who,"content":"The text of the skill","details":details})
    };
    let codex = |source: Value| json!({"type":"session_meta","timestamp":at,"payload":{"id":"c","source":source}});
    let codex_said = || json!({"type":"event_msg","timestamp":at,"payload":{"type":"user_message","message":"No, try again"}});
    let folder = ".omp/agent/sessions/demo/2026-01-10T00-00-00-000Z_main";
    let header = |extra: Value| {
        let mut header = json!({"type":"session","id":"s","timestamp":at});
        header
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        header
    };
    let helper = || {
        let again = || omp("No, try again", json!({}));
        vec![header(json!({})), again(), again()]
    };
    let request = || {
        (
            format!("{folder}.jsonl"),
            vec![header(json!({})), omp("go", json!({"attribution":"user"}))],
        )
    };
    let spawned = json!({"subagent":{"thread_spawn":{"parent_thread_id":"p"}}});
    let huge = || json!({"type":"custom","timestamp":at,"data":"x".repeat(17 << 20)});
    for (name, agent, files, tasks, repeated) in [
        ("one request", "omp", vec![request()], 1, 0),
        (
            "four messages to two helpers",
            "omp",
            vec![
                request(),
                (format!("{folder}/One.jsonl"), helper()),
                (format!("{folder}/Two.jsonl"), helper()),
            ],
            1,
            0,
        ),
        (
            "messages that omp writes",
            "omp",
            vec![(
                format!("{folder}.jsonl"),
                vec![
                    header(json!({})),
                    omp("go", json!({})),
                    omp("No, try again", json!({"attribution":"agent"})),
                    omp("No, try again", json!({"synthetic":true})),
                ],
            )],
            1,
            0,
        ),
        (
            "a person writes to a helper",
            "omp",
            vec![
                request(),
                (
                    format!("{folder}/One.jsonl"),
                    vec![
                        header(json!({})),
                        omp("do it", json!({"attribution":"agent"})),
                        omp("No, try again", json!({"attribution":"user"})),
                        omp("No, try again", json!({"attribution":"user"})),
                    ],
                ),
            ],
            3,
            1,
        ),
        (
            "a helper with a record that is too large",
            "omp",
            vec![
                request(),
                (
                    format!("{folder}/One.jsonl"),
                    [vec![header(json!({})), huge()], helper()].concat(),
                ),
            ],
            1,
            0,
        ),
        (
            "a fork that a person writes in",
            "omp",
            vec![(
                format!("{folder}.jsonl"),
                vec![
                    header(json!({"parentSession":"other"})),
                    omp("No, try again", json!({})),
                    omp("No, try again", json!({})),
                ],
            )],
            2,
            1,
        ),
        (
            "requests that omp stores with a kind of their own",
            "omp",
            vec![(
                format!("{folder}.jsonl"),
                vec![
                    header(json!({})),
                    skill(
                        "skill-prompt",
                        "user",
                        json!({"name":"deploy","args":"now"}),
                    ),
                    // Only the request is the same, the text of the skill isn't.
                    skill(
                        "skill-prompt",
                        "user",
                        json!({"prompt":"/skill:deploy now"}),
                    ),
                    skill("collab-prompt", "user", json!({"from":"guest"})),
                    skill("btw-inject", "user", Value::Null),
                    // omp and its extensions add these on their own.
                    skill("skill-prompt", "agent", json!({"name":"deploy"})),
                    skill("ultrathink-notice", "user", Value::Null),
                    skill("async-result", "agent", json!({"jobs":[]})),
                ],
            )],
            4,
            2,
        ),
        (
            "a skill that omp loads for a helper",
            "omp",
            vec![(
                format!("{folder}/One.jsonl"),
                vec![
                    header(json!({})),
                    skill("skill-prompt", "agent", json!({"name":"deploy"})),
                ],
            )],
            0,
            0,
        ),
        (
            "a helper of Codex",
            "codex",
            vec![
                (
                    ".codex/sessions/a.jsonl".to_owned(),
                    vec![codex(json!("cli")), codex_said(), codex_said()],
                ),
                (
                    ".codex/sessions/b.jsonl".to_owned(),
                    vec![
                        codex(spawned),
                        codex_said(),
                        huge(),
                        codex_said(),
                        codex_said(),
                    ],
                ),
                (
                    ".codex/sessions/c.jsonl".to_owned(),
                    vec![
                        codex(json!({"subagent":"review"})),
                        codex_said(),
                        codex_said(),
                    ],
                ),
            ],
            2,
            1,
        ),
    ] {
        let root = tempfile::tempdir()?;
        // A folder above the history can look like a session of omp.
        let home = root.path().join("2026-01-10T00-00-00_backup");
        for (path, lines) in files {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap())?;
            let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
            fs::write(path, lines)?;
        }
        let output = Command::new(support::gentrail_bin())
            .args(["scan", "--json", "--home"])
            .arg(&home)
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()?;
        let report: Value = serde_json::from_slice(&output.stdout)?;
        let found = (
            report[agent]["tasks"].as_u64(),
            report[agent]["frustration"]["repeated_prompts"].as_u64(),
        );
        assert_eq!(found, (Some(tasks), Some(repeated)), "{name}");
    }
    Ok(())
}
