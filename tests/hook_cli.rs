mod support;
use gentrail_local::test_rule::{Tool, Trigger};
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
        let mut child = Command::new(support::gentrail_bin())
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

/// The call runs, and the output explains which rules don't apply.
fn noticed(output: &Output, parts: &[&str]) -> TestResult {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout)?;
    let context = response["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("no text for the agent")?;
    let person = String::from_utf8_lossy(&output.stderr);
    for part in parts {
        assert!(context.contains(part), "{part}: {context}");
        assert!(person.contains(part), "{part}: {person}");
    }
    Ok(())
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

// Regression: rules that read `tool_input`, which is every generated rule that
// looks at a command, never matched in a hook.
#[test]
fn rules_read_the_input_by_either_name() -> TestResult {
    let fixture = Fixture::new()?;
    // The second name must not count towards the size limit of an event.
    let long = format!("rm -rf build # {}", "x".repeat(700_000));
    for command in ["rm -rf build", long.as_str()] {
        for name in ["tool_input", "tool_args"] {
            let event = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                "tool_input": {"command": command}})
            .to_string();
            let mut policy = rule("BLOCK");
            for (cel, matches) in [
                (format!("e.{name}.command.startsWith('rm -rf')"), true),
                (format!("e.{name}.command.startsWith('ls')"), false),
            ] {
                policy["condition"] = json!({"cel": cel});
                fixture.write_policy("user", &json!({"rules": [policy]}))?;
                let output = fixture.run(&["--mode", "enforce"], event.as_bytes())?;
                if matches {
                    blocked(&output);
                } else {
                    silent(&output);
                }
            }
        }
    }
    Ok(())
}

// Regression: a rule that compares a command with a text never matched it, and
// matched every number instead.
#[test]
fn an_equals_rule_blocks_only_the_exact_command() -> TestResult {
    let fixture = Fixture::new()?;
    let mut policy = rule("BLOCK");
    policy["condition"] =
        json!({"field_checks": {"tool_input.command": {"eq": "echo synthetic-block"}}});
    fixture.write_policy("user", &json!({"rules": [policy]}))?;
    for agent in ["claude", "codex"] {
        for (command, matches) in [
            (json!("echo synthetic-block"), true),
            (json!("Echo synthetic-block"), false),
            (json!("echo  synthetic-block"), false),
            (json!("echo synthetic-block "), false),
            (json!("echo synthetic-block now"), false),
            (json!(5), false),
        ] {
            let event = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                "tool_input": {"command": command}})
            .to_string();
            let output = fixture.run(&["--mode", "enforce", "--agent", agent], event.as_bytes())?;
            if matches {
                blocked(&output);
            } else {
                silent(&output);
            }
        }
    }
    Ok(())
}

// Regression: the generated rule for Codex had the tool name from the history,
// so it never matched a call. An installed rule works without a change.
#[test]
fn the_codex_test_rule_matches_only_codex() -> TestResult {
    let fixture = Fixture::new()?;
    let current = Tool::Codex.expression(Trigger::Direct);
    for cel in [
        "e.tool_name == 'exec_command' && e.direct_test == true",
        current.as_str(),
    ] {
        let mut policy = rule("BLOCK");
        policy["condition"] = json!({"cel": cel});
        fixture.write_policy("user", &json!({"rules": [policy]}))?;
        for (codex, command, matches) in [
            (true, "cargo test", true),
            (true, "nix develop -c cargo test", false),
            (false, "cargo test", false),
        ] {
            let mut event = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                "tool_input": {"command": command}});
            if codex {
                event["turn_id"] = json!("synthetic-turn");
            }
            let output = fixture.run(&["--mode", "enforce"], event.to_string().as_bytes())?;
            if matches {
                blocked(&output);
            } else {
                silent(&output);
            }
        }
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

fn session_event(session: &str) -> Result<Vec<u8>, serde_json::Error> {
    let mut event: Value = serde_json::from_slice(&event())?;
    event["session_id"] = json!(session);
    serde_json::to_vec(&event)
}

#[test]
fn a_rule_that_cannot_be_read_only_switches_off_itself() -> TestResult {
    let unreadable = [
        json!({"name":"broken","action":"UNKNOWN","condition":{"cel":"true"}}),
        json!({"name":"broken","condition":{"cel":"true"}}),
        json!({"name":"broken","action":"BLOCK","condition":{"cel":"true"},"extra":1}),
        json!({"name":"broken","action":"BLOCK","condition":{"cel":"e.tool_name +"}}),
        json!({"name":"broken","action":"BLOCK","condition":{"cel":"e.tool_name.matches('(?m)x')"}}),
        json!({"name":"broken","action":"BLOCK","condition":{"cel":"true","extra":1}}),
        json!({"name":"broken","action":"BLOCK","enabled":"false","condition":{"cel":"true"}}),
        json!({"name":"broken","action":"BLOCK","message":"x".repeat(513),"condition":{"cel":"true"}}),
        json!({"name":"broken","action":"BLOCK","condition":42}),
    ];
    for broken in unreadable {
        let fixture = Fixture::new()?;
        for reverse in [false, true] {
            let with = |action: &str| {
                let mut rules = vec![rule(action), broken.clone()];
                if reverse {
                    rules.reverse();
                }
                fixture.write_policy("user", &json!({"rules": rules}))
            };
            with("BLOCK")?;
            blocked(&fixture.run(&["--mode", "enforce"], &event())?);
            with("WARN")?;
            warned(&fixture.run(&["--mode", "enforce"], &event())?)?;
            with("ALLOW")?;
            silent(&fixture.run(&["--mode", "observe"], &event())?);
        }
    }
    Ok(())
}

#[test]
fn each_session_hears_once_about_rules_that_cannot_be_read() -> TestResult {
    let fixture = Fixture::new()?;
    let broken =
        |name: &str| json!({"name":name,"action":"BLOCK","condition":{"cel":"e.tool_name +"}});
    let run = |session: &str| fixture.run(&["--mode", "enforce"], &session_event(session)?);
    let parts = [
        "rule \"one\" (invalid CEL expression)",
        "The other rules still apply.",
        "gentrail rules list --scope user",
    ];
    // A block has its own reason, so the notice waits for another call.
    fixture.write_policy("user", &json!({"rules": [rule("BLOCK"), broken("one")]}))?;
    blocked(&run("a")?);
    fixture.write_policy("user", &json!({"rules": [rule("ALLOW"), broken("one")]}))?;
    noticed(&run("a")?, &parts)?;
    silent(&run("a")?);
    noticed(&run("b")?, &parts)?;
    silent(&run("b")?);
    // A warning of another rule and the notice fit in one answer.
    fixture.write_policy("user", &json!({"rules": [rule("WARN"), broken("one")]}))?;
    let both = run("c")?;
    warned(&both)?;
    noticed(&both, &parts)?;
    let warning = run("c")?;
    warned(&warning)?;
    assert!(!String::from_utf8_lossy(&warning.stderr).contains("one"));

    // Another problem is another notice.
    let mut unnamed = broken("");
    unnamed["message"] = json!("two\nlines");
    let rules = [
        broken("one"),
        unnamed,
        broken("three"),
        broken("four"),
        broken("five"),
    ];
    fixture.write_policy("user", &json!({"rules": rules}))?;
    noticed(
        &run("a")?,
        &[
            "rule \"one\"",
            "rule 2 (its name or message",
            "rule \"three\"",
            "and 2 more",
        ],
    )?;
    silent(&run("a")?);

    // A rule that is switched off has no effect anyway.
    let mut disabled = broken("off");
    disabled["enabled"] = json!(false);
    disabled["condition"] = json!(42);
    fixture.write_policy("user", &json!({"rules": [disabled]}))?;
    silent(&run("d")?);
    Ok(())
}

#[test]
fn antigravity_asks_once_about_rules_that_cannot_be_read() -> TestResult {
    let fixture = Fixture::new()?;
    let broken = json!({"name":"broken","action":"BLOCK","condition":{"cel":"e.tool_name +"}});
    fixture.write_policy("user", &json!({"rules": [broken]}))?;
    let call = json!({
        "hookEventName":"PreToolUse",
        "conversationId":"synthetic",
        "toolCall":{"name":"SyntheticTool","args":{}},
    })
    .to_string();
    let run = || -> Result<Value, Box<dyn std::error::Error>> {
        let output = fixture.run(&["--mode", "enforce", "--agy"], call.as_bytes())?;
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let first = run()?;
    assert_eq!(first["decision"], "ask");
    let reason = first["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("rule \"broken\""), "{reason}");
    assert_eq!(run()?, json!({}));
    Ok(())
}

#[test]
fn a_file_that_cannot_be_read_allows_the_call_and_says_so() -> TestResult {
    let parts = [
        "No local rule is applied",
        "user rules file",
        "gentrail rules list",
    ];
    let many = json!({"rules": vec![rule("BLOCK"); 65]}).to_string();
    for (policy, reason) in [
        (b"{".to_vec(), "not a valid list of rules"),
        (b"[]".to_vec(), "not a valid list of rules"),
        (
            br#"{"rules":[],"extra":1}"#.to_vec(),
            "not a valid list of rules",
        ),
        (many.into_bytes(), "more than 64 rules"),
        (vec![b' '; 16 * 1024 * 1024], "cannot open the file"),
    ] {
        let fixture = Fixture::new()?;
        fixture.write_policy("user", &json!({}))?;
        fs::write(fixture.policy("user"), policy)?;
        silent(&fixture.run(&["--mode", "observe"], &event())?);
        let output = fixture.run(&["--mode", "enforce"], &event())?;
        noticed(&output, &parts)?;
        noticed(&output, &[reason])?;
        silent(&fixture.run(&["--mode", "enforce"], &event())?);
    }
    let fixture = Fixture::new()?;
    fs::create_dir_all(fixture.policy("user"))?;
    noticed(&fixture.run(&["--mode", "enforce"], &event())?, &parts)?;
    Ok(())
}

#[test]
fn a_rule_that_fails_while_it_runs_allows_the_whole_call() -> TestResult {
    let fixture = Fixture::new()?;
    let failing = json!({"name":"failing","action":"BLOCK","condition":{"cel":"e.absent > 0"}});
    for rules in [
        [rule("BLOCK"), failing.clone()],
        [failing.clone(), rule("BLOCK")],
    ] {
        fixture.write_policy("user", &json!({"rules": rules}))?;
        silent(&fixture.run(&["--mode", "enforce"], &event())?);
    }
    Ok(())
}

#[test]
fn rules_list_shows_the_rules_that_the_hook_skips() -> TestResult {
    let fixture = Fixture::new()?;
    let list = |arguments: &[&str]| {
        Command::new(support::gentrail_bin())
            .env("HOME", &fixture.home)
            .args(["rules", "list", "--scope", "user", "--home"])
            .arg(&fixture.home)
            .args(arguments)
            .output()
    };
    let broken = json!({"name":"broken","action":"BLOCK","condition":{"cel":"e.tool_name +"}});
    let unnamed = json!({"action":"NOPE","condition":{"cel":"true"}});
    fixture.write_policy("user", &json!({"rules": [rule("BLOCK"), broken, unnamed]}))?;
    let output = list(&[])?;
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout)?;
    for line in [
        "- [BLOCK · enabled] synthetic rule  (e.tool_name == 'SyntheticTool')",
        "- [skipped] broken: can't be read (invalid CEL expression)",
        "- [skipped] rule 3: can't be read (it has an unknown, missing or invalid field)",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    let listed: Value = serde_json::from_slice(&list(&["--json"])?.stdout)?;
    assert!(listed["rules"][0].get("error").is_none());
    assert_eq!(listed["rules"][1]["error"], "invalid CEL expression");

    // An edit never rewrites a file with a rule that it can't read.
    let before = fs::read(fixture.policy("user"))?;
    let install = Command::new(support::gentrail_bin())
        .env("HOME", &fixture.home)
        .args(["rules", "install-pack", "--pack", "trust", "--home"])
        .arg(&fixture.home)
        .output()?;
    assert!(!install.status.success());
    let error = String::from_utf8(install.stderr)?;
    assert!(error.contains("rule \"broken\": invalid CEL"), "{error}");
    assert_eq!(fs::read(fixture.policy("user"))?, before);

    fs::write(fixture.policy("user"), "{")?;
    let output = list(&[])?;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr)?;
    assert!(error.contains("rules.json"), "{error}");
    assert!(error.contains("No local rule is applied"), "{error}");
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
        // A full file moves aside, once and again, and the rule still works.
        let old = audit.with_file_name("hook-events.old.jsonl");
        for size in [8 * 1024 * 1024, 8 * 1024 * 1024 - 1] {
            let file = fs::OpenOptions::new().write(true).open(&audit)?;
            file.set_len(size)?;
            blocked(&fixture.run(&["--scope", scope, "--mode", "enforce"], &event())?);
            assert_eq!(fs::metadata(&old)?.len(), size);
            assert_eq!(fs::read_to_string(&audit)?.lines().count(), 1);
        }
        assert_eq!(
            fs::read_dir(audit.parent().ok_or("no folder")?)?
                .filter_map(Result::ok)
                .filter(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("hook-events"))
                .count(),
            2
        );
        // A full file that can't move aside costs its line, not the rule.
        fs::remove_file(&old)?;
        fs::create_dir(&old)?;
        let file = fs::OpenOptions::new().write(true).open(&audit)?;
        file.set_len(8 * 1024 * 1024)?;
        blocked(&fixture.run(&["--scope", scope, "--mode", "enforce"], &event())?);
        assert_eq!(fs::metadata(&audit)?.len(), 8 * 1024 * 1024);
    }
    Ok(())
}

#[test]
fn hooks_at_the_same_time_all_apply_the_rules() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.write_policy("user", &json!({"rules": [rule("BLOCK")]}))?;
    let audit = fixture.policy("user").with_file_name("hook-events.jsonl");
    blocked(&fixture.run(&["--mode", "enforce"], &event())?);
    let old = audit.with_file_name("hook-events.old.jsonl");
    let line = fs::metadata(&audit)?.len();
    // Three more lines fit, so the file moves aside while others wait for it.
    fs::OpenOptions::new()
        .write(true)
        .open(&audit)?
        .set_len(8 * 1024 * 1024 - 3 * line)?;
    std::thread::scope(|scope| {
        let hooks: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    fixture
                        .run(&["--mode", "enforce"], &event())
                        .map_err(|error| error.to_string())
                })
            })
            .collect();
        for hook in hooks {
            blocked(&hook.join().map_err(|_| "a hook panicked")??);
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(fs::metadata(&old)?.len(), 8 * 1024 * 1024);
    assert_eq!(fs::read_to_string(&audit)?.lines().count(), 9);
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
    noticed(
        &fixture.run(&["--mode", "enforce"], &event())?,
        &["No local rule is applied"],
    )?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn trust_rule_pack_enforces_verification_before_ship_and_breaks_retry_loops() -> TestResult {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new()?;
    let home_str = fixture.home.to_str().ok_or("home")?;

    // Preserve any existing user rule when installing/removing a pack.
    fixture.write_policy("user", &json!({"rules": [rule("LOG")]}))?;
    let install = Command::new(support::gentrail_bin())
        .env("HOME", &fixture.home)
        .args([
            "rules",
            "install-pack",
            "--pack",
            "trust",
            "--scope",
            "user",
            "--json",
            "--home",
            home_str,
        ])
        .output()?;
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let report: Value = serde_json::from_slice(&install.stdout)?;
    assert_eq!(report["installed"].as_array().map(Vec::len), Some(3));
    assert_eq!(report["total_rules"], 4);

    let list = Command::new(support::gentrail_bin())
        .env("HOME", &fixture.home)
        .args([
            "rules", "list", "--scope", "user", "--json", "--home", home_str,
        ])
        .output()?;
    assert!(list.status.success());
    let listed: Value = serde_json::from_slice(&list.stdout)?;
    assert_eq!(listed["rules"].as_array().map(Vec::len), Some(4));

    let hook = |payload: Value| -> Result<Output, Box<dyn std::error::Error>> {
        fixture.run(
            &["--mode", "enforce", "--scope", "user", "--home", home_str],
            payload.to_string().as_bytes(),
        )
    };

    // 1. Editing a file marks the session unverified.
    silent(&hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Edit",
        "tool_input": {"file_path": "/repo/src/secret_app.rs"}
    }))?);

    // 2. Attempting to push before verification is blocked.
    let push_blocked = hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "git push origin main"}
    }))?;
    assert_eq!(push_blocked.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&push_blocked.stderr).contains("Unverified edits"),
        "{}",
        String::from_utf8_lossy(&push_blocked.stderr)
    );

    // 3. Running cargo test that FAILS must NOT clear unverified_edits.
    silent(&hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"}
    }))?);
    silent(&hook(json!({
        "hook_event_name": "PostToolUseFailure",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"}
    }))?);
    let still_blocked = hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "git push origin main"}
    }))?;
    assert_eq!(still_blocked.status.code(), Some(2));

    // 4. A second identical failing cargo test arms the identical retry loop warning.
    silent(&hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"}
    }))?);
    silent(&hook(json!({
        "hook_event_name": "PostToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"},
        "tool_response": {"exit_code": 1}
    }))?);
    let retry_warn = hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"}
    }))?;
    assert_eq!(retry_warn.status.code(), Some(0));
    let warn_json: Value = serde_json::from_slice(&retry_warn.stdout)?;
    assert!(
        warn_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|s| s.contains("failed twice in a row")),
        "{warn_json}"
    );

    // 5. Passing cargo test clears unverified_edits and unlocks git push.
    silent(&hook(json!({
        "hook_event_name": "PostToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"},
        "tool_response": {"exit_code": 0}
    }))?);
    silent(&hook(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "sess-e2e-canary",
        "tool_name": "Bash",
        "tool_input": {"command": "git push origin main"}
    }))?);

    // 6. Persisted state contains zero raw paths, commands, or session IDs.
    let guard_state =
        fs::read_to_string(fixture.home.join(".config/gentrail/session-guard-v1.json"))?;
    for secret in ["sess-e2e-canary", "secret_app.rs", "cargo test", "git push"] {
        assert!(
            !guard_state.contains(secret),
            "leaked {secret}: {guard_state}"
        );
    }

    // 7. Removing the pack preserves the custom rule.
    let remove = Command::new(support::gentrail_bin())
        .env("HOME", &fixture.home)
        .args([
            "rules",
            "remove-pack",
            "--pack",
            "trust",
            "--scope",
            "user",
            "--json",
            "--home",
            home_str,
        ])
        .output()?;
    assert!(remove.status.success());
    let removed: Value = serde_json::from_slice(&remove.stdout)?;
    assert_eq!(removed["removed"].as_array().map(Vec::len), Some(3));
    assert_eq!(removed["total_rules"], 1);

    // 8. Mirror macOS /var -> /private/var by passing --home through a symlinked ancestor
    // while verifying a symlinked rules.json itself is still rejected.
    let via_symlink = fixture._directory.path().join("var_alias");
    symlink(&fixture.home, &via_symlink)?;
    let alias_install = Command::new(support::gentrail_bin())
        .env("HOME", &via_symlink)
        .args([
            "rules",
            "install-pack",
            "--pack",
            "verification",
            "--scope",
            "user",
            "--home",
            via_symlink.to_str().ok_or("alias")?,
        ])
        .output()?;
    assert!(
        alias_install.status.success(),
        "{}",
        String::from_utf8_lossy(&alias_install.stderr)
    );
    Ok(())
}
