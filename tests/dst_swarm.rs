//! Antithesis-style Deterministic Simulation Testing (DST) swarm over the real
//! `gentrail` binary: randomizes filesystem chaos (corrupt JSONL, bad SQLite
//! DBs, stale /tmp hooks, custom harnesses.json, planted canary secrets) and
//! verifies `always` (safety) + `sometimes` (liveness) invariants across seeds.

use gentrail_local::dst::{Rng, SimTracker, swarm_config};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HARNESSES: [&str; 5] = ["claude", "codex", "pi", "omp", "agy"];

fn run_bin(home: &Path, args: &[&str], stdin: Option<&[u8]>) -> Result<Output, String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gentrail"));
    cmd.env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
    if let Some(bytes) = stdin
        && let Some(mut s) = child.stdin.take()
    {
        let _ = s.write_all(bytes);
    }
    child.wait_with_output().map_err(|e| format!("wait: {e}"))
}

// Integration: Antithesis-style seeded multiverse swarm exercising scan, replay,
// diagnostics, and hooks against real binaries with Always/Sometimes invariants.
#[test]
fn dst_multiverse_scanner_diagnostics_replay_and_hooks() -> TestResult {
    let (base_seed, seed_count) = swarm_config(16);
    let mut tracker = SimTracker::new();

    for offset in 0..seed_count {
        let seed = base_seed.wrapping_add(offset);
        let mut rng = Rng::new(seed);
        let dir = TempDir::new()?;
        let home = dir.path().canonicalize()?;
        let canary = format!("CANARY_SECRET_{seed}");

        // 1. Randomly populate valid sessions (with planted canary), corrupt JSONL,
        //    corrupt/oversized SQLite DBs, stale hooks, and custom harnesses.json.
        let inject_claude = rng.gen_bool(3, 4);
        let inject_corrupt_jsonl = rng.gen_bool(1, 2);
        let inject_bad_sqlite = rng.gen_bool(1, 2);
        let inject_stale_hook = rng.gen_bool(1, 2);
        let inject_custom_harness = rng.gen_bool(1, 2);

        if inject_claude {
            let p = home.join(".claude/projects/demo");
            fs::create_dir_all(&p)?;
            let mut body = fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/claude.jsonl"
            ))?;
            body = body.replace("private-canary", &canary);
            if inject_corrupt_jsonl {
                body.push_str("\n{this is truncated garbage json\n");
            }
            fs::write(p.join("session.jsonl"), body)?;
        }

        if inject_bad_sqlite {
            let agy_dir = home.join(".gemini/antigravity-cli/conversations");
            fs::create_dir_all(&agy_dir)?;
            // Invalid header / truncated SQLite DB must never abort the scan.
            fs::write(agy_dir.join("broken.db"), b"SQLite format 3\0truncated")?;
        }

        if inject_stale_hook {
            fs::create_dir_all(home.join(".claude"))?;
            fs::write(
                home.join(".claude/settings.json"),
                r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"/tmp/preview/target/debug/gentrail hook"}]}]}}"#,
            )?;
        }

        if inject_custom_harness {
            fs::create_dir_all(home.join(".config/gentrail"))?;
            fs::write(
                home.join(".config/gentrail/harnesses.json"),
                serde_json::to_string(&json!({
                    "opencode": {
                        "label": "OpenCode",
                        "executable": "opencode",
                        "sessions": {
                            "roots": [".local/share/opencode/sessions"],
                            "format": "jsonl",
                            "field_map": {
                                "tool_name": "tool.name",
                                "is_error": "result.error",
                                "tokens_in": "usage.in",
                                "cwd": "cwd"
                            }
                        }
                    }
                }))?,
            )?;
            let oc_dir = home.join(".local/share/opencode/sessions");
            fs::create_dir_all(&oc_dir)?;
            fs::write(
                oc_dir.join("s1.jsonl"),
                format!(
                    r#"{{"cwd":"/work/custom-proj","tool":{{"name":"bash"}},"result":{{"error":true}},"usage":{{"in":42}},"note":"{canary}"}}"#
                ),
            )?;
        }

        // 2. Run real `gentrail scan --scope user --json --recommendations`.
        let scan_out = run_bin(
            &home,
            &[
                "scan",
                "--scope",
                "user",
                "--as-of",
                "2026-02-01T00:00:00Z",
                "--json",
                "--recommendations",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        let stdout = String::from_utf8_lossy(&scan_out.stdout);
        let stderr = String::from_utf8_lossy(&scan_out.stderr);

        // ALWAYS: scan succeeds even with corrupt JSONL and broken SQLite DBs.
        tracker.always(
            seed,
            "scan_never_aborts_on_chaos",
            scan_out.status.success(),
            &format!("stderr={stderr}"),
        );
        // ALWAYS: planted canary secret never leaks to stdout or stderr.
        tracker.always(
            seed,
            "canary_never_leaks",
            !stdout.contains(&canary) && !stderr.contains(&canary),
            "canary appeared in scan output",
        );

        let parsed: Value = serde_json::from_slice(&scan_out.stdout)?;
        let cov_status = parsed["summary"]["coverage_status"].as_str().unwrap_or("");
        tracker.sometimes("partial_coverage_on_corrupt_db", cov_status == "partial");
        tracker.sometimes("complete_coverage_clean_home", cov_status == "complete");

        let anomalies = parsed["diagnostics"]["hook_anomalies"]
            .as_array()
            .map_or(0, Vec::len);
        tracker.sometimes("hook_anomaly_detected", anomalies > 0);
        if inject_stale_hook {
            tracker.always(
                seed,
                "stale_hook_always_flagged",
                anomalies > 0,
                "stale /tmp/target/debug hook was not flagged in diagnostics",
            );
        }

        let has_custom_tokens =
            inject_custom_harness && parsed["summary"]["tokens"].as_u64().unwrap_or(0) >= 42;
        tracker.sometimes("custom_harness_scanned", has_custom_tokens);

        // 3. Run real `gentrail replay --expression` on valid CEL.
        let replay_out = run_bin(
            &home,
            &[
                "replay",
                "--expression",
                "e.tool_name == 'Bash'",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        tracker.always(
            seed,
            "replay_never_panics",
            replay_out.status.success(),
            &String::from_utf8_lossy(&replay_out.stderr),
        );
        let replay_json: Value = serde_json::from_slice(&replay_out.stdout)?;
        let matched = replay_json["matched_calls"].as_u64().unwrap_or(0);
        tracker.sometimes("cel_replay_matched", matched > 0);

        // 4. Randomly pick a harness, install enforce hook, test fail-open on garbage stdin,
        //    test BLOCK enforcement, and remove cleanly.
        let agent = *rng.choose(&HARNESSES);
        fs::create_dir_all(home.join(".config/gentrail"))?;
        fs::write(
            home.join(".config/gentrail/rules.json"),
            serde_json::to_vec(&json!({
                "rules": [{
                    "name": "Block swarm tool",
                    "action": "BLOCK",
                    "message": "Blocked by swarm rule",
                    "condition": { "cel": "e.tool_name == 'SwarmDanger'" }
                }]
            }))?,
        )?;
        let inst = run_bin(
            &home,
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
        tracker.always(
            seed,
            "hook_install_succeeds",
            inst.status.success(),
            &format!("{agent}: {}", String::from_utf8_lossy(&inst.stderr)),
        );

        // ALWAYS: hook fails open (exit 0) on garbage stdin so it never bricks a harness.
        let garbage = run_bin(
            &home,
            &[
                "hook",
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            Some(b"{{{not-json-at-all"),
        )?;
        tracker.always(
            seed,
            "hook_always_fails_open_on_garbage",
            garbage.status.code() == Some(0),
            &format!("got {:?}", garbage.status.code()),
        );
        tracker.sometimes(
            "hook_failed_open_on_garbage",
            garbage.status.code() == Some(0),
        );

        // Enforce BLOCK rule.
        let blocked = run_bin(
            &home,
            &[
                "hook",
                "--scope",
                "user",
                "--mode",
                "enforce",
                "--home",
                &home.to_string_lossy(),
            ],
            Some(
                json!({"hook_event_name":"PreToolUse","tool_name":"SwarmDanger","tool_input":{}})
                    .to_string()
                    .as_bytes(),
            ),
        )?;
        tracker.always(
            seed,
            "hook_enforces_block",
            blocked.status.code() == Some(2),
            &format!("got {:?}", blocked.status.code()),
        );
        tracker.sometimes("hook_blocked_enforce", blocked.status.code() == Some(2));

        let rem = run_bin(
            &home,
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
        tracker.always(
            seed,
            "hook_remove_succeeds",
            rem.status.success(),
            &format!("{agent}: {}", String::from_utf8_lossy(&rem.stderr)),
        );
    }

    tracker.finish();
    Ok(())
}
