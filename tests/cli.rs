mod support;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn gentrail() -> Command {
    Command::new(support::gentrail_bin())
}

fn succeeded(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    output.stdout
}

#[test]
fn scan_matches_go_fixture_and_never_exposes_transcript_data()
-> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let claude = home.path().join(".claude/projects/project");
    let codex = home.path().join(".codex/sessions/2026");
    fs::create_dir_all(&claude)?;
    fs::create_dir_all(&codex)?;
    fs::write(
        claude.join("session.jsonl"),
        include_bytes!("fixtures/claude.jsonl"),
    )?;
    fs::write(
        codex.join("session.jsonl"),
        include_bytes!("fixtures/codex.jsonl"),
    )?;
    let invoke = || {
        gentrail()
            .arg("scan")
            .arg("--home")
            .arg(home.path())
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()
    };
    let first = succeeded(invoke()?);
    let second = succeeded(invoke()?);
    assert_eq!(first, second);
    let mut actual: Value = serde_json::from_slice(&first)?;
    // These fixtures have no token counts, so the totals are unknown, not zero.
    let usage = actual["usage"].take();
    for total in ["tokens", "estimated_cost_usd", "potential_savings_usd"] {
        assert_eq!(usage[total], Value::Null, "{total}");
    }
    assert!(usage["notes"][0].as_str().is_some());
    let agents = actual["coverage"]["by_agent"].take();
    assert_eq!(agents["claude"]["files"], 1);
    let mut parts = Vec::new();
    for agent in ["claude", "codex", "pi", "omp", "agy"] {
        let approvals = actual[agent]
            .as_object_mut()
            .and_then(|agent| agent.remove("tool_approvals"));
        assert_eq!(approvals, Some(Value::Null));
        for name in [
            "risky_action_categories",
            "risky_action_tools",
            "pii_output_categories",
        ] {
            let part = actual[agent]
                .as_object_mut()
                .and_then(|agent| agent.remove(name));
            parts.push(part.ok_or(name)?);
        }
    }
    assert_eq!(
        parts[..3],
        [
            serde_json::json!({"file_removal":3}),
            serde_json::json!({"shell":3}),
            serde_json::json!({"email":1, "ssn":1}),
        ]
    );
    let mut go_reference: Value =
        serde_json::from_str(include_str!("fixtures/scan_extended.json"))?;
    // Preserve every Go field, with the additive Rust counters expected explicitly.
    for agent in ["claude", "codex", "pi", "omp", "agy"] {
        go_reference[agent]["frustration"] = serde_json::json!({
            "correction_turns":0, "repeated_prompts":0, "rapid_aborts":0,
            "tool_failure_streaks":u64::from(agent == "claude")
        });
        go_reference[agent]["repeated_tool_approaches"] = serde_json::json!(0);
    }
    go_reference["usage"] = Value::Null;
    go_reference["findings"] = serde_json::json!([]);
    go_reference["verification"] = serde_json::json!({"sessions_with_edits":0});
    go_reference["coverage"]["by_agent"] = Value::Null;
    assert_eq!(actual, go_reference);
    let json = succeeded(
        gentrail()
            .arg("scan")
            .arg("--json")
            .arg("--home")
            .arg(home.path())
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()?,
    );
    assert_eq!(first, json);
    let plain = String::from_utf8(succeeded(
        gentrail()
            .arg("scan")
            .arg("--text")
            .arg("--home")
            .arg(home.path())
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()?,
    ))?;
    insta::assert_snapshot!("scan_text", plain);
    let text = format!("{}\n{plain}", String::from_utf8(first)?);
    for private in [
        "private-canary",
        "jane@example.com",
        "123-45-6789",
        "rm -rf",
    ] {
        assert!(!text.contains(private));
    }
    assert!(!text.contains(home.path().to_string_lossy().as_ref()));
    Ok(())
}

#[test]
fn scan_json_counts_repeated_approaches_apart_from_retry_loops()
-> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let project = home.path().join(".claude/projects/project");
    fs::create_dir_all(&project)?;
    let mut lines = String::from(
        r#"{"timestamp":"2026-01-02T00:00:00Z","type":"user","message":{"content":"synthetic task"}}
"#,
    );
    for attempt in 1..=3 {
        lines.push_str(&format!(
            r#"{{"timestamp":"2026-01-03T00:00:0{attempt}Z","type":"assistant","message":{{"content":[{{"type":"tool_use","id":"call-{attempt}","name":"Bash","input":{{"command":"false {attempt}"}}}}]}}}}
{{"timestamp":"2026-01-03T00:00:0{attempt}Z","type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"call-{attempt}","is_error":true,"content":"failed"}}]}}}}
"#
        ));
    }
    fs::write(project.join("session.jsonl"), lines)?;
    // The second plain scan reads the saved history instead of the log.
    for extra in [&[][..], &[], &["--recommendations"]] {
        let output = succeeded(
            gentrail()
                .args(["scan", "--json", "--home"])
                .arg(home.path())
                .args(["--as-of", "2026-02-01T00:00:00Z"])
                .args(extra)
                .output()?,
        );
        let report: Value = serde_json::from_slice(&output)?;
        assert_eq!(report["claude"]["failed_tool_calls"], 3, "{extra:?}");
        assert_eq!(report["claude"]["retry_loops"], 0, "{extra:?}");
        assert_eq!(report["claude"]["repeated_tool_approaches"], 1, "{extra:?}");
        for agent in ["codex", "pi", "omp", "agy"] {
            assert_eq!(report[agent]["repeated_tool_approaches"], 0, "{agent}");
        }
    }
    Ok(())
}

/// Runs `scan --json` in each way that can produce it. The second plain scan
/// reads the saved history instead of the logs.
fn scans(home: &std::path::Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    [&[][..], &[], &["--recommendations"]]
        .into_iter()
        .map(|extra| {
            let output = succeeded(
                gentrail()
                    .args(["scan", "--json", "--home"])
                    .arg(home)
                    .args(["--as-of", "2026-02-01T00:00:00Z"])
                    .args(extra)
                    .output()?,
            );
            Ok(serde_json::from_slice(&output)?)
        })
        .collect()
}

#[test]
fn scan_json_shows_who_denied_tool_approvals() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    let home = TempDir::new()?;
    let session = home.path().join(".omp/agent/sessions/shop/session.jsonl");
    fs::create_dir_all(session.parent().ok_or("no parent")?)?;
    let custom = |at: &str, kind: Value, data: Value| {
        let record = json!({"type":"custom","customType":kind,"id":"synthetic",
            "timestamp":at,"data":data});
        format!("{record}\n")
    };
    let day = "2026-01-10T10:00:00Z";
    let resolved = |at: &str, tool: &str, approved: bool, reason: Option<&str>| {
        let mut data = json!({"toolCallId":"synthetic","toolName":tool,"approved":approved,
            "by":"local","resolvedAt":at});
        if let Some(reason) = reason {
            data["reason"] = json!(reason);
        }
        custom(at, json!("tool_approval_resolved"), data)
    };
    let headless = Some("no interactive UI available");
    let mut lines = String::new();
    for _ in 0..3 {
        // Only the end of a request counts.
        lines += &custom(
            day,
            json!("tool_approval_requested"),
            json!({"toolCallId":"synthetic","toolName":"bash","approvalMode":"write"}),
        );
        lines += &resolved(day, "bash", false, headless);
    }
    // Before the report window.
    lines += &resolved("2025-12-20T10:00:00Z", "bash", false, headless);
    fs::write(&session, &lines)?;
    let first = json!({"requests":3,"denied":3,"denied_by":{"no_interactive_ui":3},
        "denied_tools":{"shell":3}});
    for report in scans(home.path())? {
        assert_eq!(report["omp"]["tool_approvals"], first);
    }

    // The next scan reads only the new part of the file.
    lines += &resolved(day, "eval", false, headless);
    lines += &resolved(day, "write", false, Some("denied by user"));
    lines += &resolved(day, "bash", false, Some("denied by extension"));
    lines += &resolved(day, "bash", false, Some("PRIVATE_REASON"));
    lines += &resolved(day, "bash", true, None);
    // An extension can write any other custom record.
    lines += &custom(day, json!({"PRIVATE_KIND":1}), json!("PRIVATE_DATA"));
    lines += &custom(
        day,
        json!("tool_approval_resolved"),
        json!(["PRIVATE_DATA"]),
    );
    fs::write(&session, &lines)?;
    let second = json!({"requests":8,"denied":7,
        "denied_by":{"no_interactive_ui":4,"user":1,"extension":1,"unknown":1},
        "denied_tools":{"shell":5,"file_write":1,"unknown":1}});
    for report in scans(home.path())? {
        assert_eq!(report["omp"]["tool_approvals"], second);
        // No record doesn't mean that nothing was denied.
        assert_eq!(report["pi"].get("tool_approvals"), Some(&Value::Null));
        assert_eq!(report["omp"]["tool_calls"], 0);
        assert_eq!(report["coverage"]["invalid_records"], 0);
        assert!(!report.to_string().contains("PRIVATE"));
    }
    Ok(())
}

#[test]
fn scan_json_splits_coverage_gaps_by_agent() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new()?;
    let write = |path: &str, text: &str| -> std::io::Result<()> {
        let path = home.path().join(path);
        fs::create_dir_all(path.parent().ok_or(std::io::ErrorKind::InvalidInput)?)?;
        fs::write(path, text)
    };
    let undated = "{\"type\":\"summary\"}\n";
    // A message or an event without a date is a gap for Claude Code. Its notes
    // have none.
    write(
        ".claude/projects/project/session.jsonl",
        &format!("{undated}{{\"type\":\"user\"}}\n{{\"type\":\"queue-operation\"}}\n"),
    )?;
    write(".omp/agent/sessions/a.jsonl", &undated.repeat(2))?;
    write(".omp/agent/sessions/b.jsonl", "not json\n")?;
    write(
        ".gemini/antigravity/conversations/unknown.db",
        "not a database",
    )?;
    for report in scans(home.path())? {
        let coverage = &report["coverage"];
        let agents = coverage["by_agent"].as_object().ok_or("no agents")?;
        assert_eq!(
            agents.keys().collect::<Vec<_>>(),
            ["agy", "claude", "codex", "omp", "pi"]
        );
        for (total, value) in coverage.as_object().ok_or("no coverage")? {
            if let Some(value) = value.as_u64() {
                let sum: u64 = agents.values().filter_map(|a| a[total].as_u64()).sum();
                assert_eq!(sum, value, "{total}");
            }
        }
        assert_eq!(agents["claude"]["undated_records"], 2);
        assert_eq!(agents["omp"]["undated_records"], 2);
        assert_eq!(agents["omp"]["invalid_records"], 1);
        assert_eq!(agents["omp"]["missing_roots"], 2);
        assert_eq!(agents["pi"]["missing_roots"], 3);
    }

    // An agent that the scan leaves out isn't reported as free of gaps.
    let output = succeeded(
        gentrail()
            .args(["scan", "--json", "--agent", "omp", "--home"])
            .arg(home.path())
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()?,
    );
    let report: Value = serde_json::from_slice(&output)?;
    let agents = report["coverage"]["by_agent"]
        .as_object()
        .ok_or("no agents")?;
    assert_eq!(agents.keys().collect::<Vec<_>>(), ["omp"]);

    // A custom harness counts files only.
    write(
        ".config/gentrail/harnesses.json",
        r#"{"demo":{"label":"Demo","executable":"demo","sessions":{"roots":[".demo"],"format":"jsonl"}}}"#,
    )?;
    write(".demo/session.jsonl", undated)?;
    for report in scans(home.path())? {
        assert_eq!(
            report["coverage"]["by_agent"]["custom"],
            serde_json::json!({"files": 1})
        );
    }
    Ok(())
}

#[test]
fn scan_json_splits_risky_actions_and_personal_data_matches()
-> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    let home = TempDir::new()?;
    let path = home.path().join(".claude/projects/project/session.jsonl");
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    let mut lines = String::new();
    let remove = "rm -rf /synthetic-private";
    for (id, (day, tool, input, output)) in [
        // Before the report window.
        ("2025-12-01", "Bash", json!({"command": remove}), "[PHONE]"),
        (
            "2026-01-03",
            "Bash",
            json!({"command": remove}),
            "jane@example.com",
        ),
        // Text of a file, so not a command.
        (
            "2026-01-03",
            "Write",
            json!({"content": remove}),
            "jane@example.com [PHONE]",
        ),
        (
            "2026-01-03",
            "Bash",
            json!({"command":"git reset --hard && git push"}),
            "[PHONE]",
        ),
        (
            "2026-01-03",
            "deploy",
            json!({"command":"chmod 777 x"}),
            "clean",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for (kind, block) in [
            (
                "assistant",
                json!({"type":"tool_use","id":id.to_string(),"name":tool,"input":input}),
            ),
            (
                "user",
                json!({"type":"tool_result","tool_use_id":id.to_string(),"content":output}),
            ),
        ] {
            let record = json!({"timestamp":format!("{day}T00:00:00Z"),"type":kind,
                "message":{"content":[block]}});
            lines.push_str(&format!("{record}\n"));
        }
    }
    fs::write(path, lines)?;
    // The second command is in two categories, but it counts once in the total.
    let categories = json!({"file_removal":1, "git_history":1, "git_push":1, "permissions":1});
    let tools = json!({"shell":2, "unknown":1});
    let kinds = json!({"email":1, "mixed":1, "placeholder":1});
    for report in scans(home.path())? {
        let claude = &report["claude"];
        assert_eq!(claude["potentially_risky_actions"], 3);
        assert_eq!(claude["risky_action_categories"], categories);
        assert_eq!(claude["risky_action_tools"], tools);
        assert_eq!(claude["potential_pii_outputs"], 3);
        assert_eq!(claude["pii_output_categories"], kinds);
        assert_eq!(report["omp"]["risky_action_categories"], json!({}));
        if let Some(summary) = report.get("summary") {
            assert_eq!(summary["risky_commands"], 3);
            assert_eq!(summary["risky_command_categories"], categories);
            assert_eq!(summary["risky_command_tools"], tools);
            assert_eq!(summary["pii_matches"], 3);
            assert_eq!(summary["pii_match_categories"], kinds);
        }
        let text = report.to_string();
        for private in ["synthetic-private", "jane@", "chmod", "deploy"] {
            assert!(!text.contains(private), "{private}");
        }
    }
    Ok(())
}

// Regression: A narrower scope counted the sessions of other folders as its own.
#[test]
fn a_narrower_scope_leaves_out_other_folders() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let home = temp.path().canonicalize()?;
    let write = |path: &str, content: &str| -> std::io::Result<()> {
        let path = home.join(path);
        fs::create_dir_all(path.parent().unwrap_or(&home))?;
        fs::write(path, content)
    };
    let work = |name: &str| home.join("work").join(name);
    for name in ["demo", "empty"] {
        fs::create_dir_all(work(name))?;
    }
    write(
        ".config/gentrail/harnesses.json",
        r#"{"custom-agent":{"label":"Custom","executable":"custom-agent","sessions":{"roots":[".custom"],
"format":"jsonl","field_map":{"cwd":"cwd","model":"model","tokens_in":"tokens"}}}}"#,
    )?;
    let custom =
        |cwd: &Path| serde_json::json!({"cwd": cwd, "model": "claude-opus-4-5", "tokens": 1000});
    // Names that share a prefix are different folders.
    for name in ["demo", "demo-two", "other"] {
        let cwd = work(name);
        write(
            &format!(".claude/projects/{name}/session.jsonl"),
            &format!(
                "{}\n",
                serde_json::json!({"type": "user", "timestamp": "2026-01-03T00:00:00Z",
                    "cwd": cwd, "message": {"content": "hello"}})
            ),
        )?;
        write(
            &format!(".custom/{name}.jsonl"),
            &format!("{}\n", custom(&cwd)),
        )?;
    }
    // A session that moves to another folder isn't only of the first one.
    write(
        ".custom/moved.jsonl",
        &format!("{}\n{}\n", custom(&work("demo")), custom(&work("other")),),
    )?;
    let run = |directory: &str, args: &[&str]| -> Result<Value, Box<dyn std::error::Error>> {
        let output = gentrail()
            .env("GENTRAIL_CREDSTORE", "file")
            .current_dir(work(directory))
            .args(args)
            .arg("--home")
            .arg(&home)
            .output()?;
        Ok(serde_json::from_slice(&succeeded(output))?)
    };
    let sessions = |directory: &str, scope: &str| -> Result<Value, Box<dyn std::error::Error>> {
        let report = run(directory, &["doctor", "--json", "--scope", scope])?;
        let mut checks = report["checks"].as_array().into_iter().flatten();
        let check = checks.find(|check| check["id"] == "sessions");
        Ok(check.cloned().unwrap_or_default())
    };

    let user = sessions("demo", "user")?;
    assert_eq!(user["status"], "ok");
    assert_eq!(
        user["summary"],
        "7 session file(s) readable across 6 configured harnesses"
    );
    let demo = sessions("demo", "dir")?;
    assert_eq!(demo["status"], "ok");
    assert_eq!(
        demo["summary"],
        "2 session file(s) readable across 6 configured harnesses. Not in this scope: 5 from other folders"
    );
    let empty = sessions("empty", "dir")?;
    assert_eq!(empty["status"], "info");
    assert_eq!(
        empty["summary"],
        "0 session files found in this scope. Not in this scope: 7 from other folders"
    );

    // Each file of the custom agent has the same tokens.
    for (scope, tokens) in [("dir", 1000), ("user", 5000)] {
        let report = run(
            "demo",
            &[
                "scan",
                "--json",
                "--as-of",
                "2026-02-01T00:00:00Z",
                "--scope",
                scope,
            ],
        )?;
        assert_eq!(report["usage"]["input_tokens"], tokens, "{scope}");
    }

    // Antigravity records no folder, and that isn't a broken file.
    write(".gemini/antigravity-cli/conversations/one.db", "")?;
    let demo = sessions("demo", "dir")?;
    assert_eq!(demo["status"], "ok");
    assert_eq!(
        demo["summary"],
        "2 session file(s) readable across 6 configured harnesses. Not in this scope: 5 from other folders; 1 from Antigravity, which records no folder"
    );
    // A session without a folder can't be placed, so the count says so.
    write(".custom/unplaced.jsonl", "{\"tokens\": 1000}\n")?;
    let demo = sessions("demo", "dir")?;
    assert_eq!(demo["status"], "warn");
    assert!(
        demo["summary"].as_str().is_some_and(
            |summary| summary.contains("1 skipped (corrupt, oversized or without a folder)")
        ),
        "{demo}"
    );
    Ok(())
}

#[test]
fn doctor_tells_hook_mode_local_rules_and_protection_apart()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let home = temp.path().canonicalize()?;
    let run = |args: &[&str]| {
        gentrail()
            .env("GENTRAIL_CREDSTORE", "file")
            .args(args)
            .arg("--home")
            .arg(&home)
            .output()
    };
    let doctor = || -> Result<Value, Box<dyn std::error::Error>> {
        let report = succeeded(run(&["doctor", "--json"])?);
        Ok(serde_json::from_slice(&report)?)
    };
    let find = |report: &Value, id: &str, label: &str| -> Value {
        let mut checks = report["checks"].as_array().into_iter().flatten();
        checks
            .find(|check| {
                check["id"] == id
                    && check["summary"]
                        .as_str()
                        .is_some_and(|summary| summary.starts_with(label))
            })
            .cloned()
            .unwrap_or_default()
    };

    succeeded(run(&[
        "hooks", "install", "--agent", "claude", "--mode", "enforce",
    ])?);
    let report = doctor()?;
    let mode = find(&report, "hook_mode", "Claude Code");
    assert_eq!(mode["status"], "info");
    assert_eq!(
        mode["summary"],
        "Claude Code: the user hook is in enforce mode, so it applies your local rules if you have any."
    );
    let rules = find(&report, "local_rules", "Local rules");
    assert_eq!(rules["status"], "info");
    assert_eq!(
        rules["summary"],
        "Local rules: none in the user scope. Policies from the web app aren't listed here."
    );
    let off = find(&report, "protection", "Claude Code");
    assert_eq!(off["status"], "info");
    assert_eq!(
        off["summary"],
        "Claude Code: sensitive-data protection is off."
    );

    let rules_file = home.join(".config/gentrail/rules.json");
    fs::create_dir_all(home.join(".config/gentrail"))?;
    fs::write(
        &rules_file,
        r#"{"rules":[{"name":"one","action":"BLOCK","condition":{"cel":"false"}},
{"name":"two","action":"BLOCK","condition":{"cel":"false"},"enabled":false}]}"#,
    )?;
    succeeded(run(&[
        "hooks",
        "install",
        "--agent",
        "claude",
        "--protection",
    ])?);
    let report = doctor()?;
    assert_eq!(
        find(&report, "local_rules", "Local rules")["summary"],
        "Local rules: 1 enabled (1 disabled) in the user scope. Policies from the web app aren't listed here."
    );
    assert_eq!(
        find(&report, "protection", "Claude Code")["summary"],
        "Claude Code: sensitive-data protection is on (block mode)."
    );
    assert_eq!(
        find(&report, "protection", "Codex")["summary"],
        "Codex: sensitive-data protection is off."
    );

    fs::write(
        &rules_file,
        r#"{"rules":[{"name":"one","action":"BLOCK","condition":{"cel":"false"}},
{"name":"two","action":"BLOCK","condition":{"cel":"false +"}}]}"#,
    )?;
    let report = doctor()?;
    let skipped = find(&report, "local_rules", "Local rules");
    assert_eq!(skipped["status"], "warn");
    assert_eq!(
        skipped["summary"],
        "Local rules: 1 enabled in the user scope. Skipped because they can't be read: 1. Policies from the web app aren't listed here."
    );
    assert!(
        skipped["fix_command"]
            .as_str()
            .is_some_and(|command| command.starts_with("gentrail rules list --scope user"))
    );

    fs::write(&rules_file, "{")?;
    let report = doctor()?;
    let invalid = find(&report, "local_rules", "Local rules");
    assert_eq!(invalid["status"], "warn");
    let text = invalid["summary"].as_str().unwrap_or_default();
    assert!(text.contains("could not read"), "{text}");
    assert!(!text.contains("none"), "{text}");
    assert_eq!(fs::read_to_string(&rules_file)?, "{");
    Ok(())
}

#[test]
fn eval_uses_e_and_keeps_errors_and_output_private() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let rule = directory.path().join("rule.json");
    let event = directory.path().join("event.json");
    fs::write(
        &rule,
        r#"{"cel":"e.total_tokens > 5000 && e.status == 'prod'","field_checks":{"ignored":"no"}}"#,
    )?;
    fs::write(
        &event,
        r#"{"total_tokens":8000,"status":"prod","private":"private-canary"}"#,
    )?;
    let output = succeeded(
        gentrail()
            .args(["eval", "--condition"])
            .arg(&rule)
            .arg("--event")
            .arg(&event)
            .output()?,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output)?,
        serde_json::json!({"matched":true})
    );
    let output = succeeded(
        gentrail()
            .args(["eval", "--expression", "e.missing > 1", "--event"])
            .arg(&event)
            .output()?,
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output)?,
        serde_json::json!({"matched":false})
    );
    let output = gentrail()
        .args(["eval", "--expression", "private-canary +", "--event"])
        .arg(&event)
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
    Ok(())
}

#[test]
fn help_version_and_argument_errors_do_not_scan_home() -> Result<(), Box<dyn std::error::Error>> {
    let unavailable = "/nonexistent/gentrail-private-canary";
    let help = succeeded(gentrail().arg("--help").env("HOME", unavailable).output()?);
    assert!(String::from_utf8(help)?.contains("Offline"));
    let version = succeeded(
        gentrail()
            .arg("--version")
            .env("HOME", unavailable)
            .output()?,
    );
    // A nightly adds its commit after the version.
    let expected = match option_env!("GENTRAIL_BUILD") {
        Some(build) if !build.is_empty() => {
            format!("gentrail {} ({build})\n", env!("CARGO_PKG_VERSION"))
        }
        _ => concat!("gentrail ", env!("CARGO_PKG_VERSION"), "\n").to_owned(),
    };
    assert_eq!(String::from_utf8(version)?, expected);
    for arguments in [
        vec!["connect", "--yes"],
        vec!["scan", "--text", "--json"],
        vec!["scan", "--text", "--text"],
        vec!["scan", "--json=true"],
        vec!["status", "--text"],
        vec!["scan", "--home", "relative"],
        vec!["scan", "--as-of", "invalid"],
        vec!["scan", "--home", unavailable, "--home", unavailable],
        vec!["eval", "--event", unavailable],
        vec![
            "eval",
            "--condition",
            unavailable,
            "--expression",
            "true",
            "--event",
            unavailable,
        ],
    ] {
        let output = gentrail()
            .args(arguments)
            .env("HOME", unavailable)
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
    }
    Ok(())
}

// Regression: dashboard first-run prompts invoke `scan --agent claude-code|codex|all`
// and `hooks uninstall --agent claude-code`, which must filter/alias cleanly.
#[test]
fn scan_agent_filter_and_hooks_uninstall_aliases_work() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let claude = home.path().join(".claude/projects/project");
    let codex = home.path().join(".codex/sessions/2026");
    fs::create_dir_all(&claude)?;
    fs::create_dir_all(&codex)?;
    fs::write(
        claude.join("session.jsonl"),
        include_bytes!("fixtures/claude.jsonl"),
    )?;
    fs::write(
        codex.join("session.jsonl"),
        include_bytes!("fixtures/codex.jsonl"),
    )?;

    let claude_only: Value = serde_json::from_slice(&succeeded(
        gentrail()
            .args([
                "scan",
                "--agent",
                "claude-code",
                "--json",
                "--as-of",
                "2026-02-01T00:00:00Z",
                "--home",
            ])
            .arg(home.path())
            .output()?,
    ))?;
    assert_eq!(claude_only["claude"]["tool_calls"].as_u64(), Some(4));
    assert_eq!(claude_only["codex"]["tool_calls"].as_u64(), Some(0));

    let codex_only: Value = serde_json::from_slice(&succeeded(
        gentrail()
            .args([
                "scan",
                "--agent",
                "codex",
                "--json",
                "--as-of",
                "2026-02-01T00:00:00Z",
                "--home",
            ])
            .arg(home.path())
            .output()?,
    ))?;
    assert_eq!(codex_only["claude"]["tool_calls"].as_u64(), Some(0));
    assert_eq!(codex_only["codex"]["tool_calls"].as_u64(), Some(1));

    let all_agents: Value = serde_json::from_slice(&succeeded(
        gentrail()
            .args([
                "scan",
                "--agent",
                "all",
                "--json",
                "--as-of",
                "2026-02-01T00:00:00Z",
                "--home",
            ])
            .arg(home.path())
            .output()?,
    ))?;
    assert_eq!(all_agents["claude"]["tool_calls"].as_u64(), Some(4));
    assert_eq!(all_agents["codex"]["tool_calls"].as_u64(), Some(1));

    let _ = succeeded(
        gentrail()
            .args(["hooks", "uninstall", "--agent", "claude-code", "--home"])
            .arg(home.path())
            .output()?,
    );
    Ok(())
}
