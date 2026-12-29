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
    assert_eq!(
        parsed["reviewer"]["status"].as_str(),
        Some("not_configured")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_detects_claude_xdg_hook_and_cli_matches_tui_reviewer_enrichment() -> TestResult {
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

    // 3. Saving the same consented reviewer in history.db (TUI preference)
    //    automatically runs the identical enrichment on plain CLI scans.
    {
        let mut history = gentrail_local::history::History::open(&home)?;
        let tx = history.connection.transaction()?;
        gentrail_local::preferences::save_reviewer(&tx, Some(gentrail_local::fix::Agent::Pi))?;
        tx.commit()?;
    }
    let saved_json_out = Command::new(bin)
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
            "--home",
            &home.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(saved_json_out.status.success());
    let saved_json: Value = serde_json::from_slice(&saved_json_out.stdout)?;
    assert_eq!(saved_json["reviewer"]["status"], "enriched");
    assert_eq!(
        saved_json["recommendations"],
        explicit_json["recommendations"]
    );

    let saved_text_out = Command::new(bin)
        .env("HOME", &home)
        .env("PATH", &fake_bin)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "scan",
            "--scope",
            "user",
            "--as-of",
            "2026-02-01T00:00:00Z",
            "--text",
            "--home",
            &home.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .output()?;
    assert!(saved_text_out.status.success());
    let saved_text = String::from_utf8_lossy(&saved_text_out.stdout);
    assert!(
        saved_text.contains("Repair stale Claude XDG hook")
            && saved_text.contains("llm-fix-xdg-hook"),
        "CLI --text should display the exact same agent-enriched recommendation: {saved_text}"
    );
    Ok(())
}
