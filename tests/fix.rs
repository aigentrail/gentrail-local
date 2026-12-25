#![cfg(unix)]
mod support;
use gentrail_local::fix::{self, Agent};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn shim(directory: &Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let shell = std::env::var("SHELL")
        .map_err(|_| "run shim tests in the pinned Nix dev shell (SHELL required)")?;
    let file = directory.join(name);
    fs::write(
        &file,
        format!(
            "#!{shell}\nprintf '%s\\0' \"$@\" > \"$GENTRAIL_CAPTURE\"\nprintf '%s' \"$PWD\" > \"$GENTRAIL_DIRECTORY\"\nexit \"${{GENTRAIL_AGENT_EXIT:-0}}\"\n"
        ),
    )?;
    fs::set_permissions(file, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn fixture(home: &Path, secret: &str) -> Result<(), Box<dyn std::error::Error>> {
    let directory = home.join(".claude/projects/private-project");
    fs::create_dir_all(&directory)?;
    let mut lines = Vec::new();
    for (index, name) in [
        "Bash", "Bash", "Bash", "Bash", "Grep", "Grep", secret, "Read",
    ]
    .into_iter()
    .enumerate()
    {
        lines.push(serde_json::json!({"timestamp":"2026-01-10T00:00:00Z", "type":"assistant", "message":{"content":[{"type":"tool_use", "id":format!("{secret}-{index}"),"name":name,"input":{"command":format!("rm -rf /private/{secret}"),"api_key":secret}}]}}).to_string());
        lines.push(serde_json::json!({"timestamp":"2026-01-10T00:00:01Z", "type":"user", "message":{"content":[{"type":"tool_result","tool_use_id":format!("{secret}-{index}"),"is_error":index != 7,"content":format!("{secret} jane@example.com 123-45-6789 4111 1111 1111 1111")}]}}).to_string());
    }
    fs::write(directory.join("private-session.jsonl"), lines.join("\n"))?;
    Ok(())
}

fn invoke(home: &Path, path: &Path) -> Command {
    let mut command = Command::new(support::gentrail_bin());
    command
        .args(["fix", "--as-of", "2026-02-01T00:00:00Z", "--home"])
        .arg(home)
        .env("PATH", path);
    command
}

#[test]
fn dry_run_is_exact_private_and_never_executes_any_path_shim()
-> Result<(), Box<dyn std::error::Error>> {
    let root = TempDir::new()?;
    let executables = root.path().join("bin");
    fs::create_dir(&executables)?;
    let capture = root.path().join("executed");
    for name in ["claude", "codex", "pi", "omp", "agy", "git", "sh", "env"] {
        shim(&executables, name)?;
    }
    let mut prompts = Vec::new();
    for secret in [
        "sk-live-PRIVATE-CANARY-abcdefgh123456789",
        "AWS_PRIVATE_CANARY_zyxwvut987654321",
    ] {
        fixture(root.path(), secret)?;
        let output = invoke(root.path(), &executables)
            .args(["--dry-run", "--agent=claude"])
            .env("GENTRAIL_CAPTURE", &capture)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        assert!(!capture.exists());
        let prompt = String::from_utf8(output.stdout)?;
        for private in [
            secret,
            "private-project",
            "private-session",
            "jane@example.com",
            "123-45-6789",
            "4111 1111 1111 1111",
            "/private/",
            "api_key",
        ] {
            assert!(!prompt.contains(private), "leaked {private}");
        }
        assert!(!prompt.contains(root.path().to_string_lossy().as_ref()));
        prompts.push(prompt);
    }
    assert_eq!(
        prompts[0], prompts[1],
        "secret substitutions cannot affect the prompt vocabulary"
    );
    insta::assert_snapshot!("fix_prompt", prompts[0]);
    let output = invoke(root.path(), &root.path().join("missing-bin"))
        .arg("--dry-run")
        .output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, prompts[0].as_bytes());
    Ok(())
}

#[test]
fn every_agent_receives_one_exact_prompt_without_shell_interpolation()
-> Result<(), Box<dyn std::error::Error>> {
    let root = TempDir::new()?;
    let executables = root.path().join("bin with spaces");
    fs::create_dir(&executables)?;
    fixture(root.path(), "PRIVATE-CANARY-$(touch injected)")?;
    let preview = invoke(root.path(), &executables)
        .arg("--dry-run")
        .output()?;
    assert!(preview.status.success());
    let capture = root.path().join("arguments");
    let directory = root.path().join("directory");
    for agent in Agent::ALL {
        shim(&executables, agent.name())?;
        let output = invoke(root.path(), &executables)
            .args(["--agent", agent.name()])
            .env("GENTRAIL_CAPTURE", &capture)
            .env("GENTRAIL_DIRECTORY", &directory)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        let bytes = fs::read(&capture)?;
        let arguments: Vec<_> = bytes
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .collect();
        let mut expected: Vec<&[u8]> = Vec::new();
        if agent == Agent::Agy {
            expected.push(b"--prompt-interactive");
        }
        expected.push(&preview.stdout);
        assert_eq!(arguments, expected);
        assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE-CANARY"));
    }
    let output = invoke(root.path(), &executables)
        .args(["--agent", "pi"])
        .env("GENTRAIL_CAPTURE", &capture)
        .env("GENTRAIL_DIRECTORY", &directory)
        .env("GENTRAIL_AGENT_EXIT", "3")
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("pi exited unsuccessfully"));
    Ok(())
}

#[test]
fn path_detection_respects_executability_precedence_and_explicit_selection()
-> Result<(), Box<dyn std::error::Error>> {
    let root = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let first = root.path().join("first");
    let second = root.path().join("second");
    fs::create_dir(&first)?;
    fs::create_dir(&second)?;
    fs::write(first.join("claude"), "not executable")?;
    fs::create_dir(first.join("codex"))?;
    for agent in Agent::ALL {
        shim(&second, agent.name())?;
    }
    std::os::unix::fs::symlink("missing", first.join("pi"))?;
    let path = std::env::join_paths([&first, &second, &second])?;
    let agents = fix::detect(Some(&path));
    assert_eq!(
        agents
            .iter()
            .map(|installed| installed.agent)
            .collect::<Vec<_>>(),
        Agent::ALL
    );
    assert!(fix::detect(None).is_empty());
    assert!(fix::select(&agents, None).is_err());
    for agent in Agent::ALL {
        assert_eq!(fix::select(&agents, Some(agent))?.agent, agent);
    }
    assert!(fix::select(&[], Some(Agent::Pi)).is_err());
    // With exactly one installed agent, the CLI auto-selects it.
    shim(&first, "omp")?;
    let capture = root.path().join("capture");
    let directory = root.path().join("directory");
    let output = invoke(root.path(), &first)
        .env("GENTRAIL_CAPTURE", &capture)
        .env("GENTRAIL_DIRECTORY", &directory)
        .output()?;
    assert!(output.status.success());
    assert!(capture.exists());
    fs::remove_file(&capture)?;
    // Ambiguous, absent, malformed, and duplicate selections must never start a harness.
    for (path, arguments) in [
        (&second, vec![]),
        (&root.path().join("missing"), vec![]),
        (&first, vec!["--agent", "claude"]),
        (&first, vec!["--agent", "private-canary"]),
        (&first, vec!["--agent", "omp", "--agent", "omp"]),
        (&first, vec!["--dry-run=true"]),
        (&first, vec!["--dry-run", "--dry-run"]),
        (&first, vec!["--mode", "observe"]),
        (&first, vec!["--yes"]),
    ] {
        let output = invoke(root.path(), path)
            .args(arguments)
            .env("GENTRAIL_CAPTURE", &capture)
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
        assert!(!capture.exists());
    }
    // Restricted-scope launches use the selected working directory, not the scan home.
    let working_directory = root.path().join("work");
    fs::create_dir(&working_directory)?;
    let output = invoke(root.path(), &first)
        .args(["--scope", "dir"])
        .current_dir(&working_directory)
        .env("GENTRAIL_CAPTURE", &capture)
        .env("GENTRAIL_DIRECTORY", &directory)
        .output()?;
    assert!(output.status.success());
    assert_eq!(
        PathBuf::from(String::from_utf8(fs::read(directory)?)?),
        working_directory
    );
    Ok(())
}

#[test]
fn guardrail_preview_replays_history_and_applies_without_clobbering()
-> Result<(), Box<dyn std::error::Error>> {
    use gentrail_local::analysis::{Recommendation, State};
    use gentrail_local::scope::Scope;
    use gentrail_local::session_guard::{
        LocalRule, PackAction, RuleInstall, install_rule, list_rules,
    };

    let root = TempDir::new()?;
    let home = root.path();
    fs::create_dir_all(home.join(".claude/projects/demo"))?;
    fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/claude.jsonl"),
        home.join(".claude/projects/demo/session.jsonl"),
    )?;

    // Seed an existing user rule that must never be clobbered.
    let existing = LocalRule {
        name: "user:keep-existing".into(),
        action: PackAction::Block,
        message: "Existing rule".into(),
        expression: "e.tool_name == 'LegacyTool'".into(),
    };
    install_rule(home, &Scope::User, &existing)?;

    let safety = Recommendation {
        id: "claude-corrections-safety".into(),
        title: "Require approval for sensitive operations".into(),
        agent: "Claude Code".into(),
        count: 3,
        sessions: 1,
        evidence: Vec::new(),
        action: "Ask for approval before destructive commands.".into(),
        state: State::Open,
    };
    let preview = fix::guardrail_preview(home, &safety)?.ok_or("missing safety candidate")?;
    assert!(preview.replay.matched_calls >= 3);
    assert_eq!(preview.replay.matched_sessions, 1);
    assert_eq!(
        preview.summary(),
        format!(
            "This rule would have caught {}/{} historical tool calls across 1 session.",
            preview.replay.matched_calls, preview.replay.total_calls
        )
    );

    match install_rule(home, &Scope::User, &preview.rule)? {
        RuleInstall::Installed { total_rules, .. } => assert_eq!(total_rules, 2),
        other => return Err(format!("expected Installed, got {other:?}").into()),
    }
    // Re-applying the same rule is idempotent.
    assert!(matches!(
        install_rule(home, &Scope::User, &preview.rule)?,
        RuleInstall::Present { .. }
    ));
    // A conflicting definition under the same name is rejected instead of clobbering.
    let mut conflicting = preview.rule.clone();
    conflicting.message = "Different message".into();
    assert!(install_rule(home, &Scope::User, &conflicting).is_err());

    let (_, rules) = list_rules(home, &Scope::User)?;
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().any(|rule| rule.name == "user:keep-existing"));
    assert!(rules.iter().any(|rule| rule.name == preview.rule.name));
    Ok(())
}
