use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    _directory: TempDir,
    home: PathBuf,
    repo: PathBuf,
    child: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let directory = TempDir::new()?;
        let home = directory.path().join("home");
        let repo = directory.path().join("repo");
        let child = repo.join("child");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&child)?;
        fs::write(repo.join(".git"), "gitdir: synthetic-unused-marker\n")?;
        Ok(Self {
            _directory: directory,
            home,
            repo,
            child,
        })
    }

    fn policy(&self, scope: &str) -> PathBuf {
        match scope {
            "user" => self.home.join(".config/gentrail/rules.json"),
            "repo" => self.repo.join(".gentrail/rules.json"),
            "dir" => self.child.join(".gentrail/rules.json"),
            _ => panic!("invalid fixture scope"),
        }
    }

    fn write_policy(&self, scope: &str, policy: &Value) -> TestResult {
        let path = self.policy(scope);
        fs::create_dir_all(path.parent().ok_or("missing fixture parent")?)?;
        fs::write(path, serde_json::to_vec(policy)?)?;
        Ok(())
    }

    fn run(&self, arguments: &[&str], input: &[u8]) -> Result<Output, Box<dyn std::error::Error>> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_gentrail"))
            .current_dir(&self.child)
            .env("HOME", &self.home)
            .env("PATH", "")
            .arg("hook")
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Oversized inputs may cause an early exit before the pipe is drained.
        if let Err(error) = child
            .stdin
            .take()
            .ok_or("missing fixture stdin")?
            .write_all(input)
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(error.into());
        }
        Ok(child.wait_with_output()?)
    }
}

fn event() -> Vec<u8> {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "SyntheticTool",
        "tool_input": {"text": "private-hook-canary", "email": "jane@example.com"}
    })
    .to_string()
    .into_bytes()
}

fn rule(action: &str) -> Value {
    json!({"name": "synthetic rule", "action": action,
        "message": "Use the approved synthetic workflow.",
        "condition": {"cel": "e.tool_name == 'SyntheticTool'"}})
}

fn silent(output: &Output) {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

fn blocked(output: &Output) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let reason = String::from_utf8_lossy(&output.stderr);
    assert!(
        reason.contains("Use the approved synthetic workflow."),
        "{reason}"
    );
    assert!(!reason.contains("private-hook-canary"));
    assert!(!reason.contains("jane@example.com"));
}

fn warned(output: &Output) -> TestResult {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout)?;
    let specific = &response["hookSpecificOutput"];
    assert_eq!(specific["hookEventName"], "PreToolUse");
    assert!(
        specific["additionalContext"]
            .as_str()
            .is_some_and(|context| context.contains("Use the approved synthetic workflow."))
    );
    for object in [&response, specific] {
        for forbidden in ["permissionDecision", "updatedInput", "continue"] {
            assert!(object.get(forbidden).is_none(), "{response}");
        }
    }
    assert!(!output.stderr.is_empty());
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("private-hook-canary"));
        assert!(!text.contains("jane@example.com"));
    }
    Ok(())
}

#[test]
fn default_and_explicit_observe_are_silent_for_every_action() -> TestResult {
    let fixture = Fixture::new()?;
    for action in ["BLOCK", "WARN", "LOG", "ALLOW"] {
        fixture.write_policy("user", &json!({"rules": [rule(action)]}))?;
        for arguments in [vec![], vec!["--mode", "observe"]] {
            silent(&fixture.run(&arguments, &event())?);
        }
    }
    Ok(())
}

#[test]
fn enforce_blocks_warns_and_leaves_log_allow_silent() -> TestResult {
    let fixture = Fixture::new()?;
    for action in ["BLOCK", "WARN", "LOG", "ALLOW"] {
        fixture.write_policy("user", &json!({"rules": [rule(action)]}))?;
        let output = fixture.run(&["--mode", "enforce"], &event())?;
        match action {
            "BLOCK" => blocked(&output),
            "WARN" => warned(&output)?,
            _ => silent(&output),
        }
    }
    Ok(())
}

#[test]
fn precedence_is_independent_of_rule_order() -> TestResult {
    let fixture = Fixture::new()?;
    for actions in [
        vec!["ALLOW", "LOG", "WARN", "BLOCK"],
        vec!["ALLOW", "LOG", "WARN"],
    ] {
        for reverse in [false, true] {
            let mut rules: Vec<Value> = actions.iter().map(|action| rule(action)).collect();
            if reverse {
                rules.reverse();
            }
            fixture.write_policy("user", &json!({"rules": rules}))?;
            let output = fixture.run(&["--mode", "enforce"], &event())?;
            if actions.contains(&"BLOCK") {
                blocked(&output);
            } else {
                warned(&output)?;
            }
        }
    }
    Ok(())
}

#[test]
fn normalization_pii_and_structured_conditions_are_available() -> TestResult {
    let fixture = Fixture::new()?;
    for condition in [
        json!({"cel": "e.event_type == 'tool_call' && e.tool_name == 'SyntheticTool' && e.tool_args.text == 'private-hook-canary' && e.pii_detected == true"}),
        json!({"field_checks": {"event_type": "tool_call", "tool_name": "SyntheticTool", "pii_detected": true}}),
    ] {
        let mut block = rule("BLOCK");
        block["condition"] = condition;
        fixture.write_policy("user", &json!({"rules": [block]}))?;
        blocked(&fixture.run(&["--mode", "enforce"], &event())?);
        let mut secret: Value = serde_json::from_slice(&event())?;
        secret["tool_input"]["email"] = Value::Null;
        secret["tool_input"]["api_key"] = json!("q8Zr4TmN2vX7pL1kW9sB");
        blocked(&fixture.run(&["--mode", "enforce"], &serde_json::to_vec(&secret)?)?);
    }
    let mut disabled = rule("BLOCK");
    disabled["enabled"] = json!(false);
    fixture.write_policy("user", &json!({"rules": [disabled, rule("WARN")]}))?;
    warned(&fixture.run(&["--mode", "enforce"], &event())?)?;
    Ok(())
}

#[test]
fn scopes_select_only_their_policy_and_home_override_is_respected() -> TestResult {
    let fixture = Fixture::new()?;
    for selected in ["user", "dir", "repo"] {
        for scope in ["user", "dir", "repo"] {
            fixture.write_policy(
                scope,
                &json!({"rules": [rule(if selected == scope { "WARN" } else { "BLOCK" })]}),
            )?;
        }
        warned(&fixture.run(&["--mode", "enforce", "--scope", selected], &event())?)?;
        fs::remove_file(fixture.policy(selected))?;
        silent(&fixture.run(&["--mode", "enforce", "--scope", selected], &event())?);
    }
    let alternate = fixture.home.join("alternate");
    let policy = alternate.join(".config/gentrail/rules.json");
    fs::create_dir_all(policy.parent().ok_or("missing fixture parent")?)?;
    fs::write(policy, json!({"rules": [rule("WARN")]}).to_string())?;
    warned(&fixture.run(
        &[
            "--mode",
            "enforce",
            "--home",
            alternate.to_str().ok_or("non-UTF8 fixture path")?,
        ],
        &event(),
    )?)?;
    Ok(())
}

#[test]
fn malformed_inputs_and_arguments_fail_open_even_in_enforce() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.write_policy("user", &json!({"rules": [rule("BLOCK")]}))?;
    for input in [
        Vec::new(),
        b"{".to_vec(),
        b"[]".to_vec(),
        json!({"hook_event_name":"PostToolUse","tool_name":"SyntheticTool","tool_input":{}})
            .to_string()
            .into_bytes(),
        json!({"hook_event_name":"PreToolUse","tool_name":"","tool_input":{}})
            .to_string()
            .into_bytes(),
        json!({"hook_event_name":"PreToolUse","tool_name":"SyntheticTool","tool_input":[]})
            .to_string()
            .into_bytes(),
        json!({"hook_event_name":"PreToolUse","tool_input":{}})
            .to_string()
            .into_bytes(),
        vec![b' '; 16 * 1024 * 1024],
    ] {
        silent(&fixture.run(&["--mode", "enforce"], &input)?);
    }
    for arguments in [
        vec!["--mode", "enforce", "--scope", "../repo"],
        vec!["--mode", "invalid"],
        vec!["--unknown"],
        vec!["--scope"],
        vec!["--help"],
    ] {
        silent(&fixture.run(&arguments, &event())?);
    }
    Ok(())
}

#[test]
fn invalid_policy_or_any_rule_error_invalidates_the_entire_policy() -> TestResult {
    let fixture = Fixture::new()?;
    for invalid in [
        json!({"name":"invalid","action":"UNKNOWN","condition":{"cel":"true"}}),
        json!({"name":"invalid","action":"BLOCK","condition":{"cel":"e.tool_name +"}}),
        json!({"name":"invalid","action":"BLOCK","condition":{"cel":"e.absent > 0"}}),
        json!({"name":"invalid","action":"BLOCK","enabled":"false","condition":{"cel":"true"}}),
        json!({"name":"invalid","action":"BLOCK","enabled":false,"condition":42}),
    ] {
        for reverse in [false, true] {
            let mut rules = vec![rule("BLOCK"), invalid.clone()];
            if reverse {
                rules.reverse();
            }
            fixture.write_policy("user", &json!({"rules": rules}))?;
            silent(&fixture.run(&["--mode", "enforce"], &event())?);
        }
    }
    for policy in [b"{".to_vec(), b"[]".to_vec(), vec![b' '; 16 * 1024 * 1024]] {
        fs::write(fixture.policy("user"), policy)?;
        silent(&fixture.run(&["--mode", "enforce"], &event())?);
    }
    fs::remove_file(fixture.policy("user"))?;
    fs::create_dir(fixture.policy("user"))?;
    silent(&fixture.run(&["--mode", "enforce"], &event())?);
    Ok(())
}

#[test]
fn audit_records_are_private_json_summaries_and_bounded() -> TestResult {
    let fixture = Fixture::new()?;
    for scope in ["user", "dir", "repo"] {
        fixture.write_policy(scope, &json!({"rules": [rule("BLOCK")]}))?;
        silent(&fixture.run(&["--scope", scope], &event())?);
        let audit = fixture.policy(scope).with_file_name("hook-events.jsonl");
        let text = fs::read_to_string(&audit)?;
        assert!(!text.is_empty());
        for private in [
            "private-hook-canary",
            "jane@example.com",
            "SyntheticTool",
            "tool_args",
            "tool_input",
        ] {
            assert!(!text.contains(private), "{text}");
        }
        for line in text.lines() {
            let record: Value = serde_json::from_str(line)?;
            assert_eq!(record["mode"], "observe");
            assert_eq!(record["action"], "BLOCK");
            assert_eq!(record["pii_detected"], true);
        }
        let file = fs::OpenOptions::new().write(true).open(&audit)?;
        file.set_len(8 * 1024 * 1024)?;
        silent(&fixture.run(&["--scope", scope, "--mode", "enforce"], &event())?);
        assert!(fs::metadata(audit)?.len() <= 8 * 1024 * 1024);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unsafe_or_busy_audit_fails_open_without_touching_another_file() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let fixture = Fixture::new()?;
    fixture.write_policy("user", &json!({"rules": [rule("BLOCK")]}))?;
    let target = fixture.home.join("private-canary");
    fs::write(&target, b"private-file-must-not-change")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    let audit = fixture.policy("user").with_file_name("hook-events.jsonl");
    symlink(&target, &audit)?;
    silent(&fixture.run(&["--mode", "enforce"], &event())?);
    fs::remove_file(&audit)?;
    fs::hard_link(&target, &audit)?;
    silent(&fixture.run(&["--mode", "enforce"], &event())?);
    fs::remove_file(&audit)?;
    assert_eq!(fs::read(target)?, b"private-file-must-not-change");
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit)?;
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o600))?;
    file.lock()?;
    silent(&fixture.run(&["--mode", "enforce"], &event())?);
    assert_eq!(file.metadata()?.len(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinked_policy_is_not_followed() -> TestResult {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new()?;
    let target = fixture.home.join("outside-policy.json");
    fs::write(&target, json!({"rules": [rule("BLOCK")]}).to_string())?;
    let policy = fixture.policy("user");
    fs::create_dir_all(policy.parent().ok_or("missing fixture parent")?)?;
    symlink(&target, &policy)?;
    silent(&fixture.run(&["--mode", "enforce"], &event())?);
    Ok(())
}
