//! End-to-end onboarding contract test: verifies `docs/agent-setup.md`,
//! `gentrail --help` / `setup --help`, and `gentrail scan --scope user --json --recommendations`
//! including `summary` and `diagnostics` blocks.
mod support;

use serde_json::Value;
use std::fs;
use std::process::{Command, Stdio};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Integration: verifies the documented onboarding guide, CLI help, and JSON scan contract.
#[test]
fn onboarding_guide_help_and_json_scan_contract() -> TestResult {
    // 1. Verify docs/agent-setup.md points to gentrail-local's install.sh (never the legacy Go edition).
    let guide = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/agent-setup.md"))?;
    assert!(
        guide.contains("aigentrail/gentrail-local/main/install.sh"),
        "docs/agent-setup.md must point to gentrail-local install.sh"
    );

    // 2. Verify CLI help lists `setup` and `saas`, and `gentrail setup --help` succeeds.
    let bin = support::gentrail_bin();
    let help = Command::new(bin).arg("--help").output()?;
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("gentrail setup"));
    assert!(help_text.contains("gentrail saas"));

    let setup_help = Command::new(bin).args(["setup", "--help"]).output()?;
    assert!(
        setup_help.status.success(),
        "gentrail setup --help failed: {}",
        String::from_utf8_lossy(&setup_help.stderr)
    );

    // 3. Verify `gentrail scan --scope user --json --recommendations` emits valid JSON
    //    with `summary` and `diagnostics` blocks on a fresh canonicalized HOME.
    let dir = TempDir::new()?;
    let home = dir.path().canonicalize()?;
    fs::create_dir_all(home.join(".claude/projects/demo"))?;
    fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/claude.jsonl"),
        home.join(".claude/projects/demo/session.jsonl"),
    )?;
    fs::write(home.join(".claude/CLAUDE.md"), "# Project rules\n")?;

    let scan = Command::new(bin)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "scan",
            "--scope",
            "user",
            "--as-of",
            "2026-02-01T00:00:00Z",
            "--json",
            "--recommendations",
            "--home",
            &home.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        scan.status.success(),
        "gentrail scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let parsed: Value = serde_json::from_slice(&scan.stdout)?;
    assert_eq!(parsed["summary"]["sessions"].as_u64(), Some(1));
    assert_eq!(parsed["summary"]["tool_calls"].as_u64(), Some(4));
    assert_eq!(parsed["summary"]["failed_tool_calls"].as_u64(), Some(3));
    assert_eq!(
        parsed["summary"]["coverage_status"].as_str(),
        Some("complete")
    );
    let instructions = parsed["diagnostics"]["instruction_files"]
        .as_array()
        .ok_or("missing diagnostics.instruction_files")?;
    assert!(
        instructions
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.ends_with(".claude/CLAUDE.md")))
    );
    assert_eq!(parsed["reviewer"]["status"].as_str(), Some("disabled"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_detects_claude_xdg_hook_and_only_the_reviewer_option_starts_an_agent() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let bin = support::gentrail_bin();
    let dir = TempDir::new()?;
    let home = dir.path().canonicalize()?;
    fs::create_dir_all(home.join(".claude/projects/demo"))?;
    fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/claude.jsonl"),
        home.join(".claude/projects/demo/session.jsonl"),
    )?;
    fs::create_dir_all(home.join(".config/claude"))?;
    fs::write(
        home.join(".config/claude/settings.json"),
        r#"{"hooks":{"PreToolUse":[{"command":"/tmp/gt-preview/target/debug/gentrail hook"}]}}"#,
    )?;

    // 1. Doctor flags the XDG Claude hook in both diagnostics and text summary.
    let doc = Command::new(bin)
        .env("HOME", &home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .args(["doctor", "--json", "--home", &home.to_string_lossy()])
        .stdin(Stdio::null())
        .output()?;
    assert!(doc.status.success());
    let doc_json: Value = serde_json::from_slice(&doc.stdout)?;
    let anomalies = doc_json["diagnostics"]["hook_anomalies"]
        .as_array()
        .ok_or("missing diagnostics.hook_anomalies")?;
    assert!(anomalies.iter().any(|a| {
        a["harness"] == "claude"
            && a["code"] == "hook_debug_binary"
            && a["path"]
                .as_str()
                .is_some_and(|p| p.ends_with(".config/claude/settings.json"))
    }));
    let hook_check = doc_json["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|c| c["id"] == "hooks"))
        .ok_or("missing hooks doctor check")?;
    assert!(
        hook_check["summary"]
            .as_str()
            .is_some_and(|s| s.contains(".config/claude/settings.json")),
        "doctor hooks summary should name the anomalous path: {hook_check}"
    );

    // 2. Fake reviewer harness on PATH verifies CLI enrichment + redirected --progress.
    let fake_bin = home.join("fake-bin");
    fs::create_dir_all(&fake_bin)?;
    let stub = fake_bin.join("pi");
    fs::write(
        &stub,
        concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '[{\"id\":\"fix-xdg-hook\",\"title\":\"Repair stale Claude XDG hook\",\"agent\":\"claude\",\"artifact_kind\":\"tool_or_hook_fix\",\"count\":3,\"sessions\":1,\"action\":\"Reinstall Claude hook with release binary.\"}]'\n"
        ),
    )?;
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))?;

    let explicit = Command::new(bin)
        .env("HOME", &home)
        .env("PATH", &fake_bin)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "scan",
            "--scope",
            "user",
            "--as-of",
            "2026-02-01T00:00:00Z",
            "--json",
            "--recommendations",
            "--reviewer",
            "pi",
            "--progress",
            "--home",
            &home.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        explicit.status.success(),
        "explicit reviewer scan failed: {}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    let stderr = String::from_utf8_lossy(&explicit.stderr);
    assert!(
        stderr.contains("gentrail: scanning user scope")
            && stderr.contains("gentrail: reviewing with pi")
            && stderr.contains("gentrail: scanned "),
        "redirected --progress should emit ongoing progress lines: {stderr}"
    );
    let explicit_json: Value = serde_json::from_slice(&explicit.stdout)?;
    assert_eq!(explicit_json["reviewer"]["status"], "enriched");
    assert_eq!(explicit_json["reviewer"]["agent"], "pi");
    assert_eq!(
        explicit_json["recommendations"][0]["id"],
        "llm-fix-xdg-hook"
    );

    // 3. The agent that the TUI saved is not started, whatever the output is.
    {
        let mut history = gentrail_local::history::History::open(&home)?;
        let tx = history.connection.transaction()?;
        gentrail_local::preferences::save_reviewer(&tx, Some(gentrail_local::fix::Agent::Pi))?;
        tx.commit()?;
    }
    // A local suggestion needs its pattern in two sessions.
    fs::copy(
        home.join(".claude/projects/demo/session.jsonl"),
        home.join(".claude/projects/demo/second.jsonl"),
    )?;
    let started = home.join("started");
    let scan = |agent: &str, options: &[&str]| -> Result<_, Box<dyn std::error::Error>> {
        fs::write(
            &stub,
            format!("#!/bin/sh\n: > '{}'\n{agent}", started.display()),
        )?;
        let _ = fs::remove_file(&started);
        let output = Command::new(bin)
            .env("HOME", &home)
            .env("PATH", &fake_bin)
            .env_remove("XDG_CONFIG_HOME")
            .args(["scan", "--scope", "user", "--as-of", "2026-02-01T00:00:00Z"])
            .args(["--home", &home.to_string_lossy()])
            .args(options)
            .stdin(Stdio::null())
            .output()?;
        Ok((output, started.exists()))
    };
    let mut local = Value::Null;
    for options in [
        &["--json", "--recommendations"][..],
        &["--json", "--recommendations", "--reviewer", "none"],
        &["--text"],
        &["--json"],
        &[],
    ] {
        let (output, ran) = scan("exit 1\n", options)?;
        assert!(output.status.success(), "{options:?}");
        assert!(!ran, "{options:?} started the saved agent");
        if options.contains(&"--recommendations") {
            local = serde_json::from_slice(&output.stdout)?;
            assert_eq!(local["reviewer"]["status"], "disabled");
            assert_eq!(
                local["recommendations"][0]["id"],
                "claude-unchanged-retries"
            );
        }
    }

    // The aggregate JSON shows progress only if asked, and is the same with it.
    let (quiet, _) = scan("exit 1\n", &["--json"])?;
    let (watched, _) = scan("exit 1\n", &["--json", "--progress"])?;
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains("gentrail: scan"));
    assert!(String::from_utf8_lossy(&watched.stderr).contains("gentrail: scanned "));
    assert_eq!(watched.stdout, quiet.stdout);

    // 4. A review that fails keeps the local suggestions and fails the command.
    for agent in ["exit 1\n", "echo 'no suggestions'\n"] {
        let (output, ran) = scan(agent, &["--json", "--reviewer", "pi"])?;
        assert!(ran);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("reviewer pi failed"));
        let failed: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(failed["reviewer"]["status"], "failed");
        assert_eq!(failed["recommendations"], local["recommendations"]);
        let (text, _) = scan(agent, &["--text", "--reviewer", "pi"])?;
        assert_eq!(text.status.code(), Some(2));
        assert_eq!(text.stdout, scan(agent, &["--text"])?.0.stdout);
    }

    // 5. No later command knows the suggestions of a review, so `fix` says why.
    for (id, says) in [
        ("llm-fix-xdg-hook", "of a reviewer are not saved"),
        ("other", "No open recommendation with that ID"),
    ] {
        let fix = Command::new(bin)
            .env("HOME", &home)
            .env("PATH", &fake_bin)
            .env_remove("XDG_CONFIG_HOME")
            .args(["fix", "--dry-run", "--scope", "user"])
            .args(["--recommendation", id, "--as-of", "2026-02-01T00:00:00Z"])
            .args(["--home", &home.to_string_lossy()])
            .output()?;
        assert!(!fix.status.success());
        assert!(String::from_utf8_lossy(&fix.stderr).contains(says), "{id}");
    }

    let (unknown, ran) = scan("exit 0\n", &["--reviewer", "bogus"])?;
    assert!(!ran && !unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("--reviewer must be"));
    Ok(())
}
