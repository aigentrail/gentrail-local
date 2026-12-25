#![cfg(unix)]
mod support;
use gentrail_local::pii;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn cli(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(support::gentrail_bin());
    command.env("HOME", home).current_dir(cwd);
    command
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    output.stdout
}

#[test]
fn verify_requires_real_protection_and_rejects_drift() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let home = temp.path().canonicalize()?;
    let run = |args: &[&str]| {
        cli(&home, &home)
            .args(args)
            .arg("--home")
            .arg(&home)
            .output()
    };
    assert_eq!(run(&["verify"])?.status.code(), Some(1));
    for agent in ["pi", "omp", "agy", "claude", "codex"] {
        success(run(&[
            "hooks",
            "install",
            "--agent",
            agent,
            "--protection",
        ])?);
    }
    let report: Value = serde_json::from_slice(&success(run(&["verify"])?))?;
    assert_eq!(report["checks"].as_array().map(Vec::len), Some(5));
    let activity: Value = serde_json::from_slice(&success(run(&["activity"])?))?;
    for row in activity["agents"].as_array().ok_or("missing activity")? {
        assert_eq!(row["health"], "block");
        assert!(row["counts"]["last_seen"].is_null());
    }
    assert!(
        !home
            .join(".config/gentrail/protection-activity-v1.json")
            .exists()
    );
    fs::write(home.join(".claude/settings.json"), "{")?;
    assert_eq!(run(&["verify"])?.status.code(), Some(1));
    success(run(&["verify", "--agent", "codex"])?);
    Ok(())
}

#[test]
fn moved_executable_repairs_only_intact_protection_for_the_selected_agent()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let home = temp.path().canonicalize()?;
    // Give the same executable a removable path without opening it for writing.
    // A concurrent fork can inherit a copy's writer and cause ETXTBSY on Linux.
    let binary = Path::new(support::gentrail_bin());
    let (_old_install, previous) = match binary.parent().and_then(|dir| TempDir::new_in(dir).ok()) {
        Some(dir) => {
            let path = dir.path().join("old Gentrail's binary");
            fs::hard_link(binary, &path)?;
            (dir, path)
        }
        None => {
            let dir = TempDir::new()?;
            let path = dir.path().join("old Gentrail's binary");
            if fs::hard_link(binary, &path).is_err() {
                #[cfg(unix)]
                {
                    let status = Command::new("cp").arg(binary).arg(&path).status()?;
                    assert!(status.success(), "copy binary failed: {status}");
                }
                #[cfg(not(unix))]
                {
                    let staged = dir.path().join("staged");
                    fs::copy(binary, &staged)?;
                    fs::rename(&staged, &path)?;
                }
            }
            (dir, path)
        }
    };
    let agents = [
        ("claude", "ask"),
        ("agy", "ask"),
        ("codex", "block"),
        ("pi", "ask"),
        ("omp", "tokenize"),
    ];
    fs::create_dir(home.join(".claude"))?;
    let settings = home.join(".claude/settings.json");
    fs::write(
        &settings,
        r#"{"theme":"dark","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"other"}]}]}}"#,
    )?;
    for (agent, mode) in agents {
        let mut install = Command::new(&previous);
        install
            .args([
                "hooks",
                "install",
                "--protection",
                "--agent",
                agent,
                "--home",
            ])
            .arg(&home);
        if mode != "block" {
            install.arg(format!("--{mode}"));
        }
        success(install.output()?);
    }
    fs::remove_file(previous)?;
    let run = |args: &[&str]| {
        cli(&home, &home)
            .args(args)
            .arg("--home")
            .arg(&home)
            .output()
    };
    let before = fs::read_to_string(&settings)?;
    assert_eq!(run(&["verify"])?.status.code(), Some(1));
    assert!(
        !run(&["verify", "--repair", "--agent", "all"])?
            .status
            .success()
    );
    let activity: Value = serde_json::from_slice(&success(run(&["activity"])?))?;
    for row in activity["agents"].as_array().ok_or("missing agents")? {
        assert_eq!(row["health"], "stale", "{row}");
    }
    assert_eq!(fs::read_to_string(&settings)?, before);
    for (agent, mode) in agents {
        assert_eq!(run(&["verify", "--agent", agent])?.status.code(), Some(1));
        let result: Value =
            serde_json::from_slice(&success(run(&["verify", "--agent", agent, "--repair"])?))?;
        assert_eq!(result["checks"][0]["mode"], mode);
    }
    let after: Value = serde_json::from_slice(&fs::read(&settings)?)?;
    assert_eq!(after["theme"], "dark");
    assert_eq!(
        after["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "other"
    );
    let edited = before.replacen("ask-claude-input", "unexpected", 1);
    fs::write(&settings, &edited)?;
    assert!(
        !run(&["verify", "--agent", "claude", "--repair"])?
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&settings)?, edited);
    let extension = home.join(".pi/agent/extensions/gentrail-protection.js");
    let changed = format!("{}\n// local changes", fs::read_to_string(&extension)?);
    fs::write(&extension, &changed)?;
    assert!(
        !run(&["verify", "--agent", "pi", "--repair"])?
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(extension)?, changed);
    Ok(())
}

#[test]
fn ask_only_gates_supported_events_and_never_approves_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let home = temp.path().canonicalize()?;
    let run = |args: &[&str]| {
        cli(&home, &home)
            .args(args)
            .arg("--home")
            .arg(&home)
            .output()
    };
    for agent in ["claude", "agy", "pi", "omp", "codex"] {
        let install = ["hooks", "install", "--agent", agent, "--protection"];
        success(run(&install)?);
        let ask = run(&[
            "hooks",
            "install",
            "--agent",
            agent,
            "--protection",
            "--ask",
        ])?;
        if agent == "codex" {
            assert!(!ask.status.success());
            continue;
        }
        success(ask);
    }
    let report: Value = serde_json::from_slice(&success(run(&["verify"])?))?;
    assert_eq!(report["checks"].as_array().map(Vec::len), Some(5));
    for check in report["checks"].as_array().ok_or("missing checks")? {
        assert_eq!(
            check["mode"],
            if check["agent"] == "codex" {
                "block"
            } else {
                "ask"
            }
        );
    }
    for (file, pointer, payload, decision, expected) in [
        (
            ".claude/settings.json",
            "/hooks/PreToolUse/0/hooks/0/command",
            json!({"hook_event_name":"PreToolUse","tool_name":"Bash","permission_mode":"default","tool_input":{"text":"test@example.com"}}),
            "/hookSpecificOutput/permissionDecision",
            "ask",
        ),
        (
            ".gemini/config/hooks.json",
            "/gentrail-protection-v1/PreToolUse/0/hooks/0/command",
            json!({"hookEventName":"PreToolUse","toolCall":{"args":{"text":"test@example.com"}}}),
            "/decision",
            "force_ask",
        ),
    ] {
        let settings: Value = serde_json::from_slice(&fs::read(home.join(file))?)?;
        let command = settings
            .pointer(pointer)
            .and_then(Value::as_str)
            .ok_or("missing handler")?;
        let mut cases = vec![(payload.to_string(), expected), ("{".into(), "deny")];
        if expected == "ask" {
            let mut automatic = payload;
            automatic["permission_mode"] = json!("auto");
            cases.push((automatic.to_string(), "deny"));
        }
        for (input, outcome) in cases {
            let mut child = Command::new("sh")
                .args(["-c", command])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            child
                .stdin
                .take()
                .ok_or("stdin")?
                .write_all(input.as_bytes())?;
            let response: Value = serde_json::from_slice(&success(child.wait_with_output()?))?;
            assert_eq!(
                response.pointer(decision).and_then(Value::as_str),
                Some(outcome)
            );
        }
    }
    let activity = success(run(&["activity"])?);
    assert!(!String::from_utf8_lossy(&activity).contains("test@example.com"));
    let report: Value = serde_json::from_slice(&activity)?;
    for row in report["agents"].as_array().ok_or("missing agents")? {
        let agent = row["agent"].as_str().ok_or("missing agent")?;
        if matches!(agent, "claude" | "agy") {
            assert_eq!(row["counts"]["approval_requests"], 1);
            assert_eq!(row["counts"]["blocked"], u64::from(agent == "claude"));
            assert_eq!(row["counts"]["errors"], 1);
        }
        success(run(&["hooks", "remove", "--agent", agent, "--protection"])?);
    }
    Ok(())
}

#[test]
fn session_activity_never_stores_inputs_or_changes_guard_decisions()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let home = temp.path().canonicalize()?;
    let invoke = |args: &[&str], bytes: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut child = cli(&home, &home)
            .args(args)
            .arg(&home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        child.stdin.take().ok_or("stdin")?.write_all(bytes)?;
        Ok(success(child.wait_with_output()?))
    };
    invoke(
        &[
            "hooks",
            "install",
            "--agent",
            "omp",
            "--protection",
            "--tokenize",
            "--home",
        ],
        b"",
    )?;
    let prompt =
        br#"{"hook_event_name":"UserPromptSubmit","prompt":"sensitive-canary@example.com"}"#;
    let denied = invoke(&["guard", "claude:prompt"], prompt)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&denied)?["decision"],
        "block"
    );
    invoke(
        &["protect-text", "omp", "tokenize", "output"],
        b"sensitive-canary@example.com",
    )?;
    let report: Value = serde_json::from_slice(&invoke(&["activity", "--home"], b"")?)?;
    assert_eq!(report["agents"][0]["counts"]["blocked"], 1);
    assert_eq!(report["agents"][3]["health"], "tokenize");
    let counts = &report["agents"][3]["counts"];
    assert_eq!(counts["outputs"], 1);
    assert_eq!(counts["tokenization_matches"], 1);
    assert_eq!(counts["findings"]["email"], 1);
    let file = home.join(".config/gentrail/protection-activity-v1.json");
    let data = fs::read_to_string(&file)?;
    for private in ["canary", "example.com", "start_byte", "end_byte", "[GT_"] {
        assert!(!data.contains(private));
    }
    fs::write(&file, "broken")?;
    assert_eq!(denied, invoke(&["guard", "claude:prompt"], prompt)?);
    assert_eq!(fs::read_to_string(file)?, "broken");
    Ok(())
}

fn hooks(
    home: &Path,
    cwd: &Path,
    action: &str,
    scope: &str,
    mode: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(success(
        cli(home, cwd)
            .args(["hooks", action, "--scope", scope, "--mode", mode, "--home"])
            .arg(home)
            .output()?,
    ))
}

#[test]
fn scoped_install_update_remove_preserves_unrelated_settings_and_pins_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let shell = std::env::split_paths(&std::env::var_os("PATH").ok_or("PATH")?)
        .map(|directory| directory.join("sh"))
        .find(|path| path.is_file())
        .ok_or("test needs the pinned shell")?;
    for scope in ["user", "repo", "dir"] {
        let temp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
        let home = temp.path().join("home with ' quotes");
        let project = temp.path().join("project with ' quotes");
        let nested = project.join("nested");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&nested)?;
        fs::create_dir(project.join(".git"))?;
        let root = match scope {
            "user" => &home,
            "repo" => &project,
            _ => &nested,
        };
        let claude = root.join(if scope == "user" {
            ".claude/settings.json"
        } else {
            ".claude/settings.local.json"
        });
        let codex = root.join(".codex/hooks.json");
        let pi = root.join(if scope == "user" {
            ".pi/agent/extensions/gentrail-local-user.js"
        } else if scope == "repo" {
            ".pi/extensions/gentrail-local-repo.js"
        } else {
            ".pi/extensions/gentrail-local-dir.js"
        });
        let original = json!({"unrelated":{"permissions":["keep"],"number":123456789012345678901234567890_u128},"hooks":{"Stop":[{"hooks":[{"type":"command","command":"keep"}]}],"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"third-party gentrail lookalike"}]},{"matcher":"*","hooks":[]}]}});
        for path in [&claude, &codex] {
            fs::create_dir_all(path.parent().ok_or("parent")?)?;
            fs::write(path, serde_json::to_vec(&original)?)?;
        }
        let before_status = hooks(&home, &nested, "status", scope, "observe")?;
        assert!(!pi.exists());
        assert_eq!(
            serde_json::from_slice::<Value>(&before_status)?[0]["state"],
            "absent"
        );
        let installed = if scope == "user" {
            success(
                cli(&home, &nested)
                    .args(["hooks", "install", "--home"])
                    .arg(&home)
                    .output()?,
            )
        } else {
            hooks(&home, &nested, "install", scope, "observe")?
        };
        if scope == "user" {
            insta::assert_snapshot!("hooks_installed", String::from_utf8(installed)?);
        }
        let bytes = [fs::read(&claude)?, fs::read(&codex)?, fs::read(&pi)?];
        hooks(&home, &nested, "install", scope, "observe")?;
        assert_eq!(
            bytes,
            [fs::read(&claude)?, fs::read(&codex)?, fs::read(&pi)?]
        );
        let policy = root.join(if scope == "user" {
            ".config/gentrail"
        } else {
            ".gentrail"
        });
        fs::create_dir_all(&policy)?;
        fs::write(
            policy.join("rules.json"),
            br#"{"rules":[{"action":"BLOCK","condition":{"cel":"true"}}]}"#,
        )?;
        for mode in ["observe", "enforce"] {
            if mode == "enforce" {
                hooks(&home, &nested, "install", scope, mode)?;
            }
            let status: Value =
                serde_json::from_slice(&hooks(&home, &nested, "status", scope, "observe")?)?;
            assert!(
                status
                    .as_array()
                    .ok_or("array")?
                    .iter()
                    .all(|agent| agent["mode"] == mode)
            );
            for path in [&claude, &codex] {
                let settings: Value = serde_json::from_slice(&fs::read(path)?)?;
                assert_eq!(settings["unrelated"], original["unrelated"]);
                assert_eq!(settings["hooks"]["Stop"], original["hooks"]["Stop"]);
                let command = settings["hooks"]["PreToolUse"]
                    .as_array()
                    .ok_or("groups")?
                    .last()
                    .ok_or("last")?["hooks"][0]["command"]
                    .as_str()
                    .ok_or("command")?;
                let mut child = Command::new(&shell)
                    .args(["-c", command])
                    .current_dir(temp.path())
                    .env("PATH", "")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                child.stdin.take().ok_or("stdin")?.write_all(
                    br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{}}"#,
                )?;
                let output = child.wait_with_output()?;
                assert_eq!(
                    output.status.code(),
                    Some(if mode == "observe" { 0 } else { 2 })
                );
                assert!(output.stdout.is_empty());
                if mode == "observe" {
                    assert!(output.stderr.is_empty());
                }
            }
        }
        hooks(&home, &nested, "remove", scope, "observe")?;
        hooks(&home, &nested, "remove", scope, "observe")?;
        for path in [&claude, &codex] {
            assert_eq!(serde_json::from_slice::<Value>(&fs::read(path)?)?, original);
        }
        assert!(!pi.exists());
    }
    Ok(())
}

#[test]
fn protection_bindings_withhold_sensitive_events_and_preserve_rule_hooks()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let home = temp.path().join("quoted ' home");
    fs::create_dir(&home)?;
    for (agent, file) in [
        ("claude", ".claude/settings.json"),
        ("codex", ".codex/hooks.json"),
    ] {
        let path = home.join(file);
        let mut rules = cli(&home, &home);
        success(
            rules
                .args(["hooks", "install", "--agent", agent, "--home"])
                .arg(&home)
                .output()?,
        );
        let original: Value = serde_json::from_slice(&fs::read(&path)?)?;
        let protect = |action: &str| {
            cli(&home, &home)
                .args(["hooks", action, "--protection", "--agent", agent, "--home"])
                .arg(&home)
                .output()
        };
        success(protect("install")?);
        let installed = fs::read(&path)?;
        success(protect("install")?);
        assert_eq!(installed, fs::read(&path)?);
        let mut settings: Value = serde_json::from_slice(&installed)?;
        for event in ["UserPromptSubmit", "PreToolUse", "PostToolUse"] {
            let groups = settings["hooks"][event].as_array().ok_or("missing hooks")?;
            for group in groups
                .iter()
                .skip(usize::from(matches!(event, "PreToolUse" | "PostToolUse")))
            {
                let command = group["hooks"][0]["command"]
                    .as_str()
                    .ok_or("missing command")?;
                let tool = group["matcher"].as_str().unwrap_or("Bash");
                let invoke = |bytes: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
                    let mut child = Command::new("sh")
                        .args(["-c", command])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()?;
                    child
                        .stdin
                        .take()
                        .ok_or("missing stdin")?
                        .write_all(bytes)?;
                    Ok(success(child.wait_with_output()?))
                };
                let payload = |text: &str| {
                    json!({"hook_event_name":event,"tool_name":tool,"prompt":text,"tool_input":{"command":text},"tool_response":{"stdout":text}}).to_string()
                };
                assert!(invoke(payload("ordinary text").as_bytes())?.is_empty());
                let denied = invoke(payload("test@example.com").as_bytes())?;
                assert_eq!(denied, invoke(b"{")?);
                assert!(!String::from_utf8_lossy(&denied).contains("test@example.com"));
                let reply: Value = serde_json::from_slice(&denied)?;
                match (event, agent) {
                    ("PreToolUse", _) => {
                        assert_eq!(reply["hookSpecificOutput"]["permissionDecision"], "deny")
                    }
                    ("PostToolUse", "claude") => {
                        assert!(reply["hookSpecificOutput"]["updatedToolOutput"].is_object())
                    }
                    _ => assert_eq!(reply["decision"], "block"),
                }
            }
        }
        settings["hooks"]["PostToolUse"][1]["matcher"] = json!("custom");
        let edited = serde_json::to_vec(&settings)?;
        fs::write(&path, &edited)?;
        assert!(!protect("remove")?.status.success());
        assert_eq!(fs::read(&path)?, edited);
        fs::write(&path, installed)?;
        success(protect("remove")?);
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(path)?)?, original);
    }
    Ok(())
}

#[test]
fn agy_uses_named_hooks_and_native_decisions() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let home = tmp.path();
    let file = home.join(".gemini/config/hooks.json");
    fs::create_dir_all(file.parent().ok_or("parent")?)?;
    let original = json!({"custom":{"enabled":false}});
    fs::write(&file, serde_json::to_vec(&original)?)?;
    let configure = |action: &str, flags: &[&str]| -> Result<(), Box<dyn std::error::Error>> {
        success(
            cli(home, home)
                .args(["hooks", action, "--agent", "agy", "--home"])
                .arg(home)
                .args(flags)
                .output()?,
        );
        Ok(())
    };
    configure("install", &["--mode", "enforce"])?;
    configure("install", &["--protection"])?;
    let settings: Value = serde_json::from_slice(&fs::read(&file)?)?;
    let bindings = &settings["gentrail-protection-v1"];
    let invoke = |handler: &Value, event: Value| -> Result<Value, Box<dyn std::error::Error>> {
        let command = handler["command"].as_str().ok_or("missing agy command")?;
        let mut child = Command::new("sh")
            .args(["-c", command])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        serde_json::to_writer(child.stdin.take().ok_or("stdin")?, &event)?;
        Ok(serde_json::from_slice(&success(child.wait_with_output()?))?)
    };
    let prompt = &bindings["PreInvocation"][0];
    assert_eq!(
        invoke(
            prompt,
            json!({"hookEventName":"PreInvocation","lastUserInput":"ordinary"})
        )?,
        json!({})
    );
    let denied = invoke(
        prompt,
        json!({"hookEventName":"PreInvocation","lastUserInput":"test@example.com"}),
    )?;
    assert_eq!(denied["terminationBehavior"], "terminate");
    let call = json!({"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":"echo test@example.com"}}});
    assert_eq!(
        invoke(&bindings["PreToolUse"][0]["hooks"][0], call.clone())?["decision"],
        "deny"
    );
    let output = invoke(
        &bindings["PostToolUse"][0]["hooks"][0],
        json!({"hookEventName":"PostToolUse","result":"test@example.com"}),
    )?;
    assert!(
        output["overwriteResult"]
            .as_str()
            .is_some_and(|text| !text.contains("test@example.com"))
    );
    let policy = home.join(".config/gentrail");
    fs::create_dir_all(&policy)?;
    fs::write(
        policy.join("rules.json"),
        br#"{"rules":[{"action":"BLOCK","condition":{"cel":"e.pii_detected == true"}}]}"#,
    )?;
    assert_eq!(
        invoke(
            &settings["gentrail-local-hooks-v1:user"]["PreToolUse"][0]["hooks"][0],
            call
        )?["decision"],
        "deny"
    );
    configure("remove", &["--protection"])?;
    configure("remove", &[])?;
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(file)?)?, original);
    Ok(())
}

#[test]
fn malformed_or_unsafe_targets_never_overwrite_other_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let home = temp.path();
    let claude = home.join(".claude/settings.json");
    let codex = home.join(".codex/hooks.json");
    fs::create_dir(home.join(".claude"))?;
    fs::create_dir(home.join(".codex"))?;
    let original = b"{\"untouched\":true}\n";
    fs::write(&claude, original)?;
    for invalid in [
        b"null".as_slice(),
        b"not JSON",
        b"{\"hooks\":[]}",
        b"{\"hooks\":{\"PreToolUse\":[{}]}}",
    ] {
        fs::write(&codex, invalid)?;
        let result = cli(home, home)
            .args(["hooks", "install", "--home"])
            .arg(home)
            .output()?;
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&claude)?, original);
        assert_eq!(fs::read(&codex)?, invalid);
    }
    fs::remove_file(&codex)?;
    symlink(&claude, &codex)?;
    assert_eq!(
        cli(home, home)
            .args(["hooks", "install", "--home"])
            .arg(home)
            .status()?
            .code(),
        Some(2)
    );
    assert_eq!(fs::read(&claude)?, original);
    fs::remove_file(&codex)?;
    fs::write(&codex, b"{}")?;
    fs::create_dir_all(home.join(".pi/agent/extensions"))?;
    let extension = home.join(".pi/agent/extensions/gentrail-local-user.js");
    fs::write(&extension, b"// unrelated extension")?;
    assert_eq!(
        cli(home, home)
            .args(["hooks", "install", "--home"])
            .arg(home)
            .status()?
            .code(),
        Some(2)
    );
    assert_eq!(fs::read(&claude)?, original);
    assert_eq!(fs::read(&extension)?, b"// unrelated extension");
    Ok(())
}

#[test]
fn pii_redaction_spans_are_ordered_private_and_idempotent() -> Result<(), Box<dyn std::error::Error>>
{
    let corpus: Value = serde_json::from_str(include_str!("fixtures/pii_conformance.json"))?;
    for case in corpus["cases"].as_array().ok_or("cases")? {
        for text in case["fields"]
            .as_array()
            .ok_or("fields")?
            .iter()
            .filter_map(Value::as_str)
        {
            let findings = pii::detect(text)?;
            let mut end = 0;
            for finding in findings {
                assert!(finding.start_byte >= end && finding.start_byte < finding.end_byte);
                assert!(
                    text.is_char_boundary(finding.start_byte as usize)
                        && text.is_char_boundary(finding.end_byte as usize)
                );
                end = finding.end_byte;
            }
            let redacted = pii::redact(text)?;
            assert_eq!(pii::redact(&redacted)?, redacted);
        }
    }
    assert_eq!(
        pii::redact("π a@example.com / 123-45-6789 / 4111 1111 1111 1111 / [PHONE]\n")?,
        "π [EMAIL] / [SSN] / [CREDIT_CARD] / [PHONE]\n"
    );
    Ok(())
}

#[test]
fn token_maps_are_private_session_specific_and_never_overwritten()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new()?;
    let home = dir.path();
    let run = |command: &str, map: &str, input: &str| {
        cli(home, home)
            .args([command, "--map", map, input])
            .output()
    };
    let original = format!("日本 alice@example.com AKIA{}", "Q7L4KVXZ2NF5S3PW");
    fs::write(home.join("input"), &original)?;
    let masked = String::from_utf8(success(run("tokenize", "first", "input")?))?;
    assert_eq!(masked.matches("[GT_").count(), 2);
    assert!(!masked.contains("alice") && !masked.contains("AKIA"));
    let second = success(run("tokenize", "second", "input")?);
    assert_ne!(second, masked.as_bytes());
    fs::write(home.join("reply"), format!("Reply: {masked}"))?;
    let first = home.join("first");
    assert_eq!(fs::metadata(&first)?.permissions().mode() & 0o777, 0o600);
    let reject = |result: Output| {
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("alice"));
    };
    reject(run("tokenize", "first", "input")?);
    reject(run("detokenize", "second", "reply")?);
    assert_eq!(
        success(run("detokenize", "first", "reply")?),
        format!("Reply: {original}").as_bytes()
    );
    symlink(&first, home.join("link"))?;
    reject(run("detokenize", "link", "reply")?);
    fs::set_permissions(&first, fs::Permissions::from_mode(0o644))?;
    reject(run("detokenize", "first", "reply")?);
    Ok(())
}

#[test]
fn pii_commands_accept_files_and_stdin_but_never_emit_partial_results()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let input = temp.path().join("input.txt");
    let text = "hello private@example.com, 123-45-6789\n";
    fs::write(&input, text)?;
    for command in ["pii", "redact"] {
        let file_output = success(
            cli(temp.path(), temp.path())
                .arg(command)
                .arg(&input)
                .output()?,
        );
        let mut child = cli(temp.path(), temp.path())
            .arg(command)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or("stdin")?
            .write_all(text.as_bytes())?;
        assert_eq!(success(child.wait_with_output()?), file_output);
        assert!(!String::from_utf8_lossy(&file_output).contains("private@example.com"));
        assert!(!String::from_utf8_lossy(&file_output).contains("123-45-6789"));
        insta::assert_snapshot!(command, String::from_utf8(file_output)?);
    }
    assert_eq!(fs::read_to_string(&input)?, text);
    for invalid in [
        vec![0xff],
        vec![b'x'; (1 << 20) + 1],
        "[EMAIL] ".repeat(4097).into_bytes(),
    ] {
        fs::write(&input, invalid)?;
        for command in ["pii", "redact"] {
            let output = cli(temp.path(), temp.path())
                .arg(command)
                .arg(&input)
                .output()?;
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
        }
    }
    let alias = temp.path().join("alias");
    symlink(&input, &alias)?;
    assert_eq!(
        cli(temp.path(), temp.path())
            .arg("redact")
            .arg(alias)
            .output()?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn status_is_read_only_custom_homes_are_explicit_and_bad_flags_never_install()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let home = temp.path().join("home");
    fs::create_dir(&home)?;
    let status = hooks(&home, &home, "status", "user", "observe")?;
    assert!(
        serde_json::from_slice::<Value>(&status)?
            .as_array()
            .ok_or("status")?
            .iter()
            .all(|entry| entry["state"] == "absent")
    );
    assert_eq!(fs::read_dir(&home)?.count(), 0);
    for arguments in [
        vec!["hooks"],
        vec!["hooks", "unknown"],
        vec!["hooks", "install", "--agent", "other"],
        vec!["hooks", "install", "--agent", "pi", "--agent", "claude"],
        vec!["hooks", "install", "--mode", "invalid"],
        vec!["hooks", "install", "--scope", "repo"],
        vec!["hooks", "install", "--home", "relative"],
        vec!["pii", "one", "two"],
        vec!["redact", "--scope", "user"],
    ] {
        let output = cli(&home, &home).args(arguments).output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read_dir(&home)?.count(), 0);
    }
    let custom = temp.path().join("custom");
    let invoke = |action: &str| {
        cli(&home, &home)
            .args(["hooks", action])
            .env("CLAUDE_CONFIG_DIR", custom.join("claude"))
            .env("CODEX_HOME", custom.join("codex"))
            .env("PI_CODING_AGENT_DIR", custom.join("pi"))
            .output()
    };
    success(invoke("install")?);
    for file in [
        "claude/settings.json",
        "codex/hooks.json",
        "pi/extensions/gentrail-local-user.js",
    ] {
        assert!(custom.join(file).is_file());
    }
    // Antigravity has no custom home override and keeps its own named hooks.
    assert!(home.join(".gemini/config/hooks.json").is_file());
    assert!(!home.join(".pi").exists());
    assert!(!home.join(".omp").exists());
    success(invoke("remove")?);
    assert!(!custom.join("pi/extensions/gentrail-local-user.js").exists());
    // Explicit home must win over every ambient agent override.
    let output = cli(&home, &home)
        .args(["hooks", "install", "--agent", "claude", "--home"])
        .arg(&home)
        .env("CLAUDE_CONFIG_DIR", temp.path().join("must-not-exist"))
        .output()?;
    success(output);
    assert!(home.join(".claude/settings.json").exists());
    assert!(!temp.path().join("must-not-exist").exists());
    Ok(())
}
