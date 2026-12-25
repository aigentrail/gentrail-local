mod support;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn gentrail(directory: &Path) -> Command {
    let mut command = Command::new(support::gentrail_bin());
    command.current_dir(directory).env("PATH", "");
    command
}

fn result(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| panic!("result JSON: {error}"))
}

#[test]
fn scopes_select_session_directories_not_transcript_names() -> TestResult {
    let directory = TempDir::new_in(std::env::temp_dir().canonicalize()?)?;
    let home = directory.path().join("home");
    let repo = directory.path().join("repo");
    let child = repo.join("child");
    fs::create_dir_all(&child)?;
    // A worktree marker is a file, not necessarily a .git directory.
    fs::write(repo.join(".git"), "gitdir: /not-opened-by-gentrail\n")?;
    let claude = home.join(".claude/projects/unrelated-encoded-name");
    fs::create_dir_all(&claude)?;
    for (name, cwd) in [
        ("root", Some(repo.clone())),
        ("child", Some(child.clone())),
        ("prefix", Some(directory.path().join("repo-other"))),
        ("outside", Some(directory.path().join("outside"))),
        ("unknown", None),
    ] {
        fs::write(
            claude.join(format!("{name}.jsonl")),
            json!({
                "type": "user", "timestamp": "2026-01-03T00:00:00Z",
                "cwd": cwd, "message": {"content": "synthetic task"}
            })
            .to_string(),
        )?;
    }
    for (root, header, message) in [
        (
            ".codex/sessions",
            json!({"type":"session_meta","payload":{"cwd":child}}),
            json!({"type":"event_msg","timestamp":"2026-01-03T00:00:00Z","payload":{"type":"user_message"}}),
        ),
        (
            ".pi/agent/sessions",
            json!({"type":"session","cwd":repo}),
            json!({"type":"message","timestamp":"2026-01-03T00:00:00Z","message":{"role":"user","content":"synthetic task"}}),
        ),
        (
            ".omp/agent/sessions",
            json!({"type":"session","cwd":child}),
            json!({"type":"message","timestamp":"2026-01-03T00:00:00Z","message":{"role":"user","content":"synthetic task"}}),
        ),
    ] {
        fs::create_dir_all(home.join(root))?;
        fs::write(
            home.join(root).join("session.jsonl"),
            format!("{header}\n{message}\n"),
        )?;
    }
    let agy = home.join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&agy)?;
    fs::write(
        agy.join("session.jsonl"),
        include_bytes!("fixtures/agy.jsonl"),
    )?;
    for (scope, counts) in [
        ("repo", [2, 1, 1, 1]),
        ("dir", [1, 1, 0, 1]),
        ("user", [5, 1, 1, 1]),
    ] {
        let output = result(
            gentrail(&child)
                .args(["scan", "--scope", scope, "--home"])
                .arg(&home)
                .args(["--as-of", "2026-02-01T00:00:00Z"])
                .output()?,
        );
        for (agent, expected) in ["claude", "codex", "pi", "omp"].into_iter().zip(counts) {
            assert_eq!(output[agent]["tasks"], expected, "{scope}: {agent}");
        }
        if scope != "user" {
            assert_eq!(output["agy"]["tasks"], 0);
            assert_eq!(output["coverage"]["unsupported_files"], 2);
        }
        assert!(
            !output
                .to_string()
                .contains(directory.path().to_string_lossy().as_ref())
        );
    }
    Ok(())
}

#[test]
fn restricted_scope_rejects_directory_changes_and_ambiguous_metadata() -> TestResult {
    let directory = TempDir::new()?;
    let root = directory.path().canonicalize()?;
    let home = root.join("home");
    let claude = home.join(".claude/projects/project");
    fs::create_dir_all(&claude)?;
    let path = claude.join("session.jsonl");
    let first = json!({"type":"user","timestamp":"2026-01-03T00:00:00Z","cwd":root,"message":{"content":"task"}});
    let mut invalid_utf8 = format!("{{\"cwd\":{},\"ignored\":\"", json!(root)).into_bytes();
    invalid_utf8.extend_from_slice(b"\xff\"}");
    for suffix in [
        json!({"cwd":"/outside-private-canary"})
            .to_string()
            .into_bytes(),
        json!({"cwd":"/private-canary/../ambiguous"})
            .to_string()
            .into_bytes(),
        format!("{{\"cwd\":\"/private-canary\",\"cwd\":{}}}", json!(root)).into_bytes(),
        invalid_utf8,
    ] {
        fs::write(&path, [format!("{first}\n").as_bytes(), &suffix].concat())?;
        let output = gentrail(&root)
            .args(["scan", "--scope", "dir", "--home"])
            .arg(&home)
            .args(["--as-of", "2026-02-01T00:00:00Z"])
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
    }
    Ok(())
}

#[test]
fn observe_never_blocks_and_enforce_only_changes_explicit_eval_exit_status() -> TestResult {
    let directory = TempDir::new()?;
    let event = directory.path().join("event.json");
    let original = r#"{"private":"private-canary"}"#;
    fs::write(&event, original)?;
    for matched in [false, true] {
        for mode in [None, Some("observe"), Some("enforce")] {
            let mut command = gentrail(directory.path());
            command
                .args([
                    "eval",
                    "--expression",
                    if matched { "true" } else { "false" },
                    "--event",
                ])
                .arg(&event);
            if let Some(mode) = mode {
                command.args(["--mode", mode]);
            }
            let output = command.output()?;
            assert_eq!(
                output.status.code(),
                Some(i32::from(matched && mode == Some("enforce")))
            );
            assert!(output.stderr.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout)?,
                json!({"matched":matched})
            );
            assert_eq!(fs::read_to_string(&event)?, original);
        }
    }
    Ok(())
}

#[test]
fn status_is_read_only_and_invalid_options_never_scan() -> TestResult {
    let directory = TempDir::new()?;
    let output = result(
        gentrail(directory.path())
            .arg("status")
            .env("HOME", "/private-canary-missing")
            .output()?,
    );
    assert_eq!(
        output,
        json!({"schema_version":1,"scope":"user","mode":"observe","network":"disabled","connected":false,
        "persistent_configuration":false,"enforcement":"explicit_eval_or_hook","pii_redaction":"local_bounded"})
    );
    let output = result(
        gentrail(directory.path())
            .args(["status", "--scope=dir", "--mode=enforce"])
            .output()?,
    );
    assert_eq!(output["scope"], "dir");
    assert_eq!(output["mode"], "enforce");
    for arguments in [
        vec!["status", "--scope", "repo"],
        vec!["status", "--scope", "private-canary"],
        vec!["status", "--mode", "private-canary"],
        vec!["status", "--scope", "user", "--scope", "dir"],
        vec!["status", "--mode", "observe", "--mode", "enforce"],
        vec!["scan", "--mode", "enforce"],
        vec!["scan", "--scope"],
        vec!["update", "--scope", "repo"],
        vec!["connect", "--mode", "enforce"],
    ] {
        let output = gentrail(directory.path())
            .args(&arguments)
            .env("HOME", "/private-canary-missing")
            .output()?;
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-canary"));
    }
    assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    Ok(())
}
