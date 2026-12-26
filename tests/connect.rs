mod support;
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};

#[test]
fn dry_run_and_decline_keep_exact_redacted_summary_local() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let home = directory.path().join("synthetic-home");
    let sessions = home.join(".claude/projects/synthetic");
    fs::create_dir_all(&sessions)?;
    fs::write(
        sessions.join("session.jsonl"),
        include_bytes!("fixtures/claude.jsonl"),
    )?;
    fs::write(home.join("auth.json"), "synthetic credential canary")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let endpoint = format!("https://{}/summary", listener.local_addr()?);
    let invoke = |command: &str| {
        let mut invocation = Command::new(support::gentrail_bin());
        invocation
            .current_dir(directory.path())
            .arg(command)
            .arg("--home")
            .arg(&home)
            .args(["--as-of", "2026-02-01T00:00:00Z"]);
        invocation
    };
    let scan = invoke("scan").output()?;
    assert!(scan.status.success());
    // The upload has the counts of the scan, without the token and spend totals.
    let mut counts: serde_json::Value = serde_json::from_slice(&scan.stdout)?;
    let usage = counts.as_object_mut().and_then(|scan| scan.remove("usage"));
    assert!(usage.is_some());
    // Nor the problems, which have names.
    let findings = counts
        .as_object_mut()
        .and_then(|scan| scan.remove("findings"));
    assert_eq!(findings, Some(serde_json::json!([])));
    // Nor whether the work was tested.
    let tested = counts
        .as_object_mut()
        .and_then(|scan| scan.remove("verification"));
    assert!(tested.is_some());
    // Nor the coverage of each agent.
    let agents = counts["coverage"]
        .as_object_mut()
        .and_then(|coverage| coverage.remove("by_agent"));
    assert!(agents.is_some());
    // Nor the counts that stay on this machine.
    for agent in ["claude", "codex", "pi", "omp", "agy"] {
        for name in [
            "repeated_tool_approaches",
            "risky_action_categories",
            "risky_action_tools",
            "pii_output_categories",
            "tool_approvals",
        ] {
            let local = counts[agent]
                .as_object_mut()
                .and_then(|agent| agent.remove(name));
            assert!(local.is_some(), "{agent}: {name}");
        }
    }
    for (index, flags, answer) in [
        (0, vec!["--dry-run", "--yes"], "yes\n"),
        (1, vec![], "no\n"),
        (2, vec![], ""),
        (
            3,
            vec![],
            "yes             must not accept truncated confirmation\n",
        ),
    ] {
        let summary = directory.path().join(format!("summary-{index}.json"));
        let mut child = invoke("connect")
            .args(flags)
            .arg("--endpoint")
            .arg(&endpoint)
            .arg("--output")
            .arg(&summary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut input) = child.stdin.take() {
            input.write_all(answer.as_bytes())?;
        }
        let result = child.wait_with_output()?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(fs::read(summary)?, result.stdout);
        let json: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(json, counts);
        assert_eq!(json["schema_version"], 1);
        let preview = String::from_utf8(result.stdout)?;
        for secret in [
            "private-canary",
            "jane@example.com",
            "123-45-6789",
            "synthetic credential canary",
        ] {
            assert!(!preview.contains(secret));
        }
        assert!(!preview.contains(home.to_string_lossy().as_ref()));
        assert_eq!(
            listener.accept().err().map(|error| error.kind()),
            Some(std::io::ErrorKind::WouldBlock)
        );
    }
    Ok(())
}

#[test]
fn default_connect_is_local_and_does_not_overwrite_existing_output()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let summary = directory.path().join("summary.json");
    let run = || {
        Command::new(support::gentrail_bin())
            .current_dir(directory.path())
            .args(["connect", "--home"])
            .arg(directory.path())
            .args(["--output"])
            .arg(&summary)
            .output()
    };
    let first = run()?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stderr).contains("Nothing sent"));
    assert_eq!(first.stdout, fs::read(&summary)?);
    let second = run()?;
    assert_eq!(second.status.code(), Some(2));
    assert!(second.stdout.is_empty());
    assert_eq!(first.stdout, fs::read(&summary)?);
    Ok(())
}

#[test]
fn opt_in_flags_do_not_leak_into_other_commands() -> Result<(), Box<dyn std::error::Error>> {
    for arguments in [
        vec!["scan", "--yes"],
        vec!["status", "--endpoint", "https://example.test"],
        vec!["update", "--check", "--check"],
        vec!["update", "--endpoint", "https://example.test"],
        vec!["connect", "--yes"],
        vec!["connect", "--dry-run=true"],
    ] {
        let result = Command::new(support::gentrail_bin())
            .args(arguments)
            .env("HOME", "/does-not-exist/synthetic-home")
            .output()?;
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
    }
    let result = Command::new(support::gentrail_bin())
        .args(["update", "--help"])
        .env("HOME", "/does-not-exist/synthetic-home")
        .output()?;
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("SHA256"));
    Ok(())
}
