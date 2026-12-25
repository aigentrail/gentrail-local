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
    Ok(())
}
