//! Per-harness hook contract tests (Tier 1) and JS extension runtime tests
//! (Tier 2) covering claude, codex, pi, omp, and agy.
mod support;

use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HARNESSES: [&str; 5] = ["claude", "codex", "pi", "omp", "agy"];

fn run_gentrail(home: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<Output, String> {
    let mut cmd = Command::new(support::gentrail_bin());
    cmd.env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn gentrail: {e}"))?;
    if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(bytes)
            .map_err(|e| format!("write stdin: {e}"))?;
    }
    child
        .wait_with_output()
        .map_err(|e| format!("wait gentrail: {e}"))
}

fn write_test_rules(home: &Path) -> TestResult {
    let rules_dir = home.join(".config/gentrail");
    fs::create_dir_all(&rules_dir)?;
    let policy = json!({
        "rules": [
            {
                "name": "Block destructive tool",
                "action": "BLOCK",
                "message": "Blocked destructive tool.",
                "condition": {
                    "cel": "e.tool_name == 'DangerousTool'"
                }
            },
            {
                "name": "Warn on curl tool",
                "action": "WARN",
                "message": "Warn on curl usage.",
                "condition": {
                    "cel": "e.tool_name == 'WarnTool'"
                }
            }
        ]
    });
    fs::write(rules_dir.join("rules.json"), serde_json::to_vec(&policy)?)?;
    Ok(())
}

/// Tier 1: Hermetic install -> verify -> enforce (BLOCK / WARN / ALLOW) -> remove
/// across every supported harness.
#[test]
fn per_harness_install_verify_enforce_remove_matrix() -> TestResult {
    for agent in HARNESSES {
        let dir = TempDir::new()?;
        let home = dir.path().canonicalize()?;
        let home = home.as_path();
        write_test_rules(home)?;

        // 1. Install enforce hook for this harness.
        let install = run_gentrail(
            home,
            &[
                "hooks",
                "install",
                "--agent",
                agent,
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        assert!(
            install.status.success(),
            "{agent}: hooks install failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );

        // 2. Verify hook status reports installed.
        let status = run_gentrail(
            home,
            &[
                "hooks",
                "status",
                "--agent",
                agent,
                "--scope",
                "user",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        assert!(
            status.status.success(),
            "{agent}: hooks status failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        // 3. Replay BLOCK, WARN, and ALLOW events through `gentrail hook`.
        let block_ev = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "DangerousTool",
            "tool_input": { "command": "rm -rf /tmp/demo" }
        });
        let block_out = run_gentrail(
            home,
            &[
                "hook",
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            Some(block_ev.to_string().as_bytes()),
        )?;
        assert_eq!(
            block_out.status.code(),
            Some(2),
            "{agent}: expected exit 2 for BLOCK rule, got {:?} (stderr: {})",
            block_out.status.code(),
            String::from_utf8_lossy(&block_out.stderr)
        );

        let warn_ev = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "WarnTool",
            "tool_input": { "command": "curl https://example.com" }
        });
        let warn_out = run_gentrail(
            home,
            &[
                "hook",
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            Some(warn_ev.to_string().as_bytes()),
        )?;
        assert_eq!(
            warn_out.status.code(),
            Some(0),
            "{agent}: expected exit 0 for WARN rule"
        );
        let warn_text = format!(
            "{}{}",
            String::from_utf8_lossy(&warn_out.stdout),
            String::from_utf8_lossy(&warn_out.stderr)
        );
        assert!(
            warn_text.contains("Warn on curl"),
            "{agent}: expected warning text, got: {warn_text}"
        );

        let allow_ev = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": "echo hello" }
        });
        let allow_out = run_gentrail(
            home,
            &[
                "hook",
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            Some(allow_ev.to_string().as_bytes()),
        )?;
        assert_eq!(
            allow_out.status.code(),
            Some(0),
            "{agent}: expected exit 0 for benign command"
        );

        // 4. Remove hook cleanly.
        let remove = run_gentrail(
            home,
            &[
                "hooks",
                "remove",
                "--agent",
                agent,
                "--scope",
                "user",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        assert!(
            remove.status.success(),
            "{agent}: hooks remove failed: {}",
            String::from_utf8_lossy(&remove.stderr)
        );
    }
    Ok(())
}

/// Tier 2: Load the generated JS extensions for `pi` and `omp` in Node (when
/// available on PATH) to verify JS syntax and live `tool_call` interception
/// against the real `gentrail` binary.
#[test]
fn pi_and_omp_js_extension_runtime_executes_real_binary() -> TestResult {
    let has_node = Command::new("node")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_node {
        return Ok(());
    }

    for (agent, ext_rel) in [
        ("pi", ".pi/agent/extensions/gentrail-local-user.js"),
        ("omp", ".omp/agent/extensions/gentrail-local-user.js"),
    ] {
        let dir = TempDir::new()?;
        let home = dir.path().canonicalize()?;
        let home = home.as_path();
        write_test_rules(home)?;

        let install = run_gentrail(
            home,
            &[
                "hooks",
                "install",
                "--agent",
                agent,
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        assert!(
            install.status.success(),
            "{agent}: install failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );

        let ext_path: PathBuf = home.join(ext_rel);
        assert!(
            ext_path.exists(),
            "{agent}: expected extension at {}",
            ext_path.display()
        );

        // Syntax check + live mock-host execution invoking the real gentrail binary.
        let harness_script = r#"
const path = process.argv[1];
const mod = await import("file://" + path);
const register = mod.default;
if (typeof register !== "function") throw new Error("missing default export");
let onToolCall = null;
register({
  on(event, fn) {
    if (event === "tool_call") onToolCall = fn;
  }
});
if (typeof onToolCall !== "function") throw new Error("extension did not register tool_call");
const blocked = await onToolCall({ toolName: "DangerousTool", input: { command: "rm -rf /tmp/x" } });
if (!blocked || blocked.block !== true) {
  throw new Error("expected block=true, got: " + JSON.stringify(blocked));
}
const allowed = await onToolCall({ toolName: "SafeTool", input: { command: "echo ok" } });
if (allowed && allowed.block === true) {
  throw new Error("expected benign command allowed, got: " + JSON.stringify(allowed));
}
"#;
        let out = Command::new("node")
            .env("HOME", home)
            .env_remove("XDG_CONFIG_HOME")
            .args([
                "--input-type=module",
                "-e",
                harness_script,
                &ext_path.to_string_lossy(),
            ])
            .output()?;
        assert!(
            out.status.success(),
            "{agent}: JS extension runtime test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}
