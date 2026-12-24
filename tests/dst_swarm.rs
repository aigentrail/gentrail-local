//! Antithesis-style Deterministic Simulation Testing (DST) swarm over the real
//! `gentrail` binary and SaaS client: randomizes filesystem chaos (corrupt
//! JSONL, bad SQLite DBs, read-only dirs, symlinks, stale /tmp hooks, custom
//! harnesses.json, planted canary secrets) AND SaaS network faults (400, 401,
//! 429, 500, truncated JSON), emits structured pre-observability JSONL
//! telemetry (`GENTRAIL_DST_TELEMETRY_PATH`), and verifies `always` (safety) +
//! `sometimes` (liveness) invariants across seeds.

use flate2::read::GzDecoder;
use gentrail_local::dst::{Frontier, RewindConfig, Rng, SimTracker, swarm_config};
use gentrail_local::fix::Agent;
use gentrail_local::saas::{
    Connection, DecideRequest, WhenUnreachable, decide, import_history, sync_sessions,
};
use gentrail_local::scope::Scope;
use gentrail_local::structures::BitSet64;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HARNESSES: [&str; 5] = ["claude", "codex", "pi", "omp", "agy"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaasFaultMode {
    Ok,
    PartialReject,
    Http400,
    Http401,
    Http429,
    Http500,
    TruncatedJson,
}

impl SaasFaultMode {
    const ALL: [Self; 6] = [
        Self::Ok,
        Self::Http400,
        Self::Http401,
        Self::Http429,
        Self::Http500,
        Self::TruncatedJson,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PartialReject => "partial_reject",
            Self::Http400 => "http_400",
            Self::Http401 => "http_401",
            Self::Http429 => "http_429",
            Self::Http500 => "http_500",
            Self::TruncatedJson => "truncated_json",
        }
    }
}

struct FaultSaasServer {
    addr: String,
    mode: Arc<Mutex<SaasFaultMode>>,
    received_otlp: Arc<Mutex<Vec<Value>>>,
    gzipped_batches: Arc<AtomicUsize>,
}

impl FaultSaasServer {
    fn start() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = format!("http://{}", listener.local_addr()?);
        let mode = Arc::new(Mutex::new(SaasFaultMode::Ok));
        let received_otlp = Arc::new(Mutex::new(Vec::new()));
        let gzipped_batches = Arc::new(AtomicUsize::new(0));
        let mode_clone = Arc::clone(&mode);
        let otlp_clone = Arc::clone(&received_otlp);
        let gz_clone = Arc::clone(&gzipped_batches);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(cloned);
                let mut content_length = 0usize;
                let mut is_gzip = false;
                let mut first = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if first.is_empty() {
                        first = line.clone();
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("content-encoding")
                            && v.trim().eq_ignore_ascii_case("gzip")
                        {
                            is_gzip = true;
                        }
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut body_bytes = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body_bytes);
                }
                let decoded_bytes = if is_gzip {
                    let mut decoder = GzDecoder::new(&body_bytes[..]);
                    let mut out = Vec::new();
                    if decoder.read_to_end(&mut out).is_ok() {
                        out
                    } else {
                        body_bytes
                    }
                } else {
                    body_bytes
                };
                let path = first.split_whitespace().nth(1).unwrap_or_default();
                if path == "/v1/traces" && is_gzip {
                    gz_clone.fetch_add(1, Ordering::Relaxed);
                }
                let current_mode = *mode_clone.lock().unwrap_or_else(|e| e.into_inner());

                let decoded_val = if path == "/v1/traces" {
                    serde_json::from_slice::<Value>(&decoded_bytes).ok()
                } else {
                    None
                };
                let is_empty_probe = decoded_val
                    .as_ref()
                    .and_then(|v| v["resourceSpans"].as_array())
                    .is_some_and(Vec::is_empty);

                let (status, extra_headers, resp_body) = match current_mode {
                    SaasFaultMode::Ok => {
                        if path == "/v1/traces" {
                            if !is_empty_probe && let Some(parsed) = decoded_val.clone() {
                                otlp_clone
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(parsed);
                            }
                            ("200 OK", "", r#"{"partialSuccess":{}}"#)
                        } else if path == "/api/v1/decide" {
                            ("200 OK", "", r#"{"decision":"ALLOW"}"#)
                        } else {
                            ("200 OK", "", r#"{"ok":true}"#)
                        }
                    }
                    SaasFaultMode::PartialReject => {
                        if path == "/v1/traces" {
                            if is_empty_probe {
                                ("200 OK", "", r#"{}"#)
                            } else {
                                if let Some(parsed) = decoded_val.clone() {
                                    otlp_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(parsed);
                                }
                                (
                                    "200 OK",
                                    "",
                                    r#"{"partialSuccess":{"rejectedSpans":"1","errorMessage":"simulated partial reject"}}"#,
                                )
                            }
                        } else if path == "/api/v1/decide" {
                            ("200 OK", "", r#"{"decision":"ALLOW"}"#)
                        } else {
                            ("200 OK", "", r#"{"ok":true}"#)
                        }
                    }
                    SaasFaultMode::Http400 => ("400 Bad Request", "", r#"{"error":"bad request"}"#),
                    SaasFaultMode::Http401 => {
                        ("401 Unauthorized", "", r#"{"error":"unauthorized"}"#)
                    }
                    SaasFaultMode::Http429 => (
                        "429 Too Many Requests",
                        "Retry-After: 0\r\n",
                        r#"{"error":"rate limited","retry_after_seconds":0}"#,
                    ),
                    SaasFaultMode::Http500 => {
                        ("500 Internal Server Error", "", r#"{"error":"boom"}"#)
                    }
                    SaasFaultMode::TruncatedJson => ("200 OK", "", r#"{"decision":"ALLOW"#),
                };

                let receipt = if path == "/v1/traces"
                    && matches!(
                        current_mode,
                        SaasFaultMode::Ok | SaasFaultMode::PartialReject
                    ) {
                    let decoded = decoded_val.unwrap_or_default();
                    let n: usize = decoded["resourceSpans"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .flat_map(|resource| {
                            resource["scopeSpans"].as_array().into_iter().flatten()
                        })
                        .map(|scope| scope["spans"].as_array().map_or(0, Vec::len))
                        .sum();
                    let rejected = usize::from(
                        !is_empty_probe && matches!(current_mode, SaasFaultMode::PartialReject),
                    );
                    format!(
                        "Gentrail-Accepted-Spans: {}\r\nGentrail-Trace-Epoch: 0\r\n",
                        n.saturating_sub(rejected)
                    )
                } else {
                    String::new()
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}{receipt}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });

        Ok(Self {
            addr,
            mode,
            received_otlp,
            gzipped_batches,
        })
    }

    fn set_mode(&self, next: SaasFaultMode) {
        *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = next;
    }

    fn take_otlp(&self) -> Vec<Value> {
        std::mem::take(&mut *self.received_otlp.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn gzipped_count(&self) -> usize {
        self.gzipped_batches.load(Ordering::Relaxed)
    }
}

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
// diagnostics, hooks, and fault-injected SaaS against real binaries with
// Always/Sometimes invariants and pre-observability JSONL telemetry.
#[test]
fn dst_multiverse_scanner_diagnostics_replay_and_hooks() -> TestResult {
    let (base_seed, seed_count) = swarm_config(36);
    let mut tracker = SimTracker::from_env();
    let saas_server = FaultSaasServer::start()?;
    let swarm_start = Instant::now();
    let binary_size_bytes = fs::metadata(env!("CARGO_BIN_EXE_gentrail"))
        .map(|m| m.len())
        .unwrap_or(0);

    for offset in 0..seed_count {
        let seed = base_seed.wrapping_add(offset);
        let mut rng = Rng::new(seed);
        let dir = TempDir::new()?;
        let home = dir.path().canonicalize()?;
        let canary = format!("CANARY_SECRET_{seed}");

        // 1. Randomly populate valid sessions (with planted canary), corrupt JSONL,
        //    corrupt/oversized SQLite DBs, read-only dirs, symlinks, stale hooks,
        //    and custom harnesses.json.
        let inject_claude = rng.gen_bool(3, 4);
        let inject_corrupt_jsonl = rng.gen_bool(1, 2);
        let inject_bad_sqlite = rng.gen_bool(1, 2);
        let inject_stale_hook = rng.gen_bool(1, 2);
        let inject_custom_harness = rng.gen_bool(1, 2);
        let inject_readonly_dir = inject_claude && rng.gen_bool(1, 3);
        let inject_symlink_dir = rng.gen_bool(3, 4);
        let inject_closed_wal_db = rng.gen_bool(1, 2);

        let claude_dir = home.join(".claude/projects/demo");
        if inject_claude {
            fs::create_dir_all(&claude_dir)?;
            let mut body = fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/claude.jsonl"
            ))?;
            body = body.replace("private-canary", &canary);
            if inject_corrupt_jsonl {
                body.push_str("\n{this is truncated garbage json\0\n");
            }
            fs::write(claude_dir.join("session.jsonl"), body)?;
        }

        #[cfg(unix)]
        if inject_symlink_dir {
            let real_dir = home.join(".real-omp-sessions");
            fs::create_dir_all(&real_dir)?;
            fs::write(
                real_dir.join("s1.jsonl"),
                r#"{"type":"session","id":"omp-sym-1","cwd":"/work/sym"}
{"type":"message","timestamp":"2026-01-20T00:00:01Z","message":{"role":"assistant","model":"claude-sonnet-4","usage":{"input":10,"output":5,"cost":{"total":0.001}},"content":[{"type":"toolCall","id":"tc-1","name":"bash","arguments":{"command":"echo ok"}}]}}"#,
            )?;
            let omp_parent = home.join(".omp/agent");
            fs::create_dir_all(&omp_parent)?;
            std::os::unix::fs::symlink(&real_dir, omp_parent.join("sessions"))?;
        }

        if inject_bad_sqlite {
            let agy_dir = home.join(".gemini/antigravity-cli/conversations");
            fs::create_dir_all(&agy_dir)?;
            // Invalid header / truncated SQLite DB must never abort the scan.
            fs::write(agy_dir.join("broken.db"), b"SQLite format 3\0truncated")?;
        }

        if inject_closed_wal_db {
            let agy_dir = home.join(".gemini/antigravity-cli/conversations");
            fs::create_dir_all(&agy_dir)?;
            let db_path = agy_dir.join("closed_wal.db");
            let conn = rusqlite::Connection::open(&db_path)?;
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
            conn.execute_batch(include_str!("fixtures/agy.sql"))?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            drop(conn);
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

        #[cfg(unix)]
        if inject_readonly_dir {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o555))?;
        }

        // 2. Run real `gentrail scan --scope user --json --recommendations`.
        let scan_start = Instant::now();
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
        let scan_ms = scan_start.elapsed().as_millis() as u64;

        #[cfg(unix)]
        if inject_readonly_dir {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o755));
        }

        let stdout = String::from_utf8_lossy(&scan_out.stdout);
        let stderr = String::from_utf8_lossy(&scan_out.stderr);

        // ALWAYS: scan succeeds even with corrupt JSONL, read-only dirs, symlinks, and broken SQLite DBs.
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
        let skipped_files = parsed["coverage"]["skipped_files"].as_u64().unwrap_or(0);
        tracker.sometimes("partial_coverage_on_corrupt_db", cov_status == "partial");
        tracker.sometimes("complete_coverage_clean_home", cov_status == "complete");
        tracker.sometimes(
            "readonly_session_dir_scanned",
            inject_readonly_dir && scan_out.status.success(),
        );
        tracker.sometimes(
            "symlink_session_dir_scanned",
            inject_symlink_dir && scan_out.status.success(),
        );
        if inject_closed_wal_db {
            let agy_dir = home.join(".gemini/antigravity-cli/conversations");
            let make_agy_readonly = rng.gen_bool(1, 2);
            #[cfg(unix)]
            if make_agy_readonly {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&agy_dir, fs::Permissions::from_mode(0o555))?;
            }
            let wal_scan = run_bin(
                &home,
                &[
                    "scan",
                    "--scope",
                    "user",
                    "--as-of",
                    "2026-05-31T00:00:00Z",
                    "--json",
                    "--home",
                    &home.to_string_lossy(),
                ],
                None,
            )?;
            #[cfg(unix)]
            if make_agy_readonly {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&agy_dir, fs::Permissions::from_mode(0o755));
            }
            let wal_parsed: Value = serde_json::from_slice(&wal_scan.stdout)?;
            let agy_calls = wal_parsed["agy"]["tool_calls"].as_u64().unwrap_or(0);
            tracker.always(
                seed,
                "closed_wal_sqlite_always_scanned",
                wal_scan.status.success() && agy_calls == 3,
                &format!(
                    "closed WAL SQLite DB scan failed or missed calls: status={:?}, agy_calls={agy_calls}, stderr={}",
                    wal_scan.status.code(),
                    String::from_utf8_lossy(&wal_scan.stderr)
                ),
            );
            tracker.sometimes("closed_wal_sqlite_scanned", agy_calls == 3);
            tracker.sometimes(
                "closed_wal_sqlite_readonly_dir_scanned",
                make_agy_readonly && agy_calls == 3,
            );
        }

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

        // 3. Run real `gentrail replay --expression --fault-suite` on valid CEL.
        let replay_out = run_bin(
            &home,
            &[
                "replay",
                "--expression",
                "e.tool_name == 'Bash'",
                "--fault-suite",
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
        let fault_cases = replay_json["fault_suite"]["total_cases"]
            .as_u64()
            .unwrap_or(0);
        tracker.always(
            seed,
            "replay_fault_suite_populated",
            fault_cases > 0,
            "fault_suite.total_cases was 0",
        );
        tracker.sometimes("cel_replay_matched", matched > 0);

        // 3b. Run real `gentrail doctor --json` and `gentrail history-import --dry-run --json`.
        let doctor_out = run_bin(
            &home,
            &[
                "doctor",
                "--scope",
                "user",
                "--json",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        tracker.always(
            seed,
            "doctor_never_panics_on_chaos",
            doctor_out.status.success(),
            &String::from_utf8_lossy(&doctor_out.stderr),
        );
        let doctor_json: Value = serde_json::from_slice(&doctor_out.stdout)?;
        tracker.always(
            seed,
            "doctor_returns_checks",
            doctor_json["checks"]
                .as_array()
                .is_some_and(|c| c.len() >= 5),
            "doctor returned fewer than 5 checks",
        );

        let import_out = run_bin(
            &home,
            &[
                "history-import",
                "--agent",
                "omp",
                // This fixture uses a fixed date. Exercise rolling windows
                // separately with the clock-relative frontier fixtures.
                "--all",
                "--dry-run",
                "--json",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        tracker.always(
            seed,
            "history_import_dry_run_succeeds",
            import_out.status.success(),
            &String::from_utf8_lossy(&import_out.stderr),
        );
        let import_json: Value = serde_json::from_slice(&import_out.stdout)?;
        tracker.sometimes(
            "history_import_found_sessions",
            import_json["sessions_found"].as_u64().unwrap_or(0) > 0,
        );

        let fb_out = run_bin(
            &home,
            &[
                "feedback",
                "--scope",
                "user",
                "--stdout",
                "--note",
                "swarm-check",
                "--home",
                &home.to_string_lossy(),
            ],
            None,
        )?;
        let fb_stdout = String::from_utf8_lossy(&fb_out.stdout);
        tracker.always(
            seed,
            "feedback_never_panics_on_chaos",
            fb_out.status.success(),
            &String::from_utf8_lossy(&fb_out.stderr),
        );
        tracker.always(
            seed,
            "feedback_canary_never_leaks",
            !fb_stdout.contains(&canary),
            "canary leaked into feedback bundle",
        );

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

        // 5. Fault-injected SaaS client checks (`decide` + `sync_sessions`).
        let saas_fault = *rng.choose(&SaasFaultMode::ALL);
        let when_unreachable = if rng.gen_bool(1, 2) {
            WhenUnreachable::Allow
        } else {
            WhenUnreachable::Block
        };
        saas_server.set_mode(saas_fault);
        let _ = saas_server.take_otlp();

        let conn = Connection::new(
            Agent::Omp,
            &saas_server.addr,
            "swarm-key",
            None,
            when_unreachable,
        )?;
        conn.save(&home)?;

        let decide_res = decide(
            &conn,
            &DecideRequest {
                event_type: "PreToolUse".to_owned(),
                tool_name: "Bash".to_owned(),
                tool_id: "t1".to_owned(),
                tool_args: json!({"command": "echo hi"}),
                agent_id: "gentrail-omp".to_owned(),
                invocation_id: "inv-1".to_owned(),
                request_id: "req-1".to_owned(),
            },
        );
        match saas_fault {
            SaasFaultMode::Ok | SaasFaultMode::PartialReject | SaasFaultMode::Http401 => {
                // 200 ALLOW or 401 account-inactive must never block the user's harness.
                tracker.always(
                    seed,
                    "saas_decide_ok_or_inactive_allows",
                    matches!(decide_res, Ok(ref resp) if resp.decision == "ALLOW"),
                    &format!("fault={saas_fault:?} got={decide_res:?}"),
                );
            }
            SaasFaultMode::Http500 => {
                let expected_ok = match when_unreachable {
                    WhenUnreachable::Allow => {
                        matches!(decide_res, Ok(ref resp) if resp.decision == "ALLOW")
                    }
                    WhenUnreachable::Block => {
                        matches!(decide_res, Ok(ref resp) if resp.decision == "BLOCK")
                    }
                };
                tracker.always(
                    seed,
                    "saas_decide_5xx_respects_unreachable_policy",
                    expected_ok,
                    &format!("fault={saas_fault:?} policy={when_unreachable:?} got={decide_res:?}"),
                );
            }
            SaasFaultMode::Http400 | SaasFaultMode::Http429 | SaasFaultMode::TruncatedJson => {
                tracker.always(
                    seed,
                    "saas_decide_surfaces_client_or_decode_error",
                    decide_res.is_err(),
                    &format!("fault={saas_fault:?} unexpectedly succeeded: {decide_res:?}"),
                );
            }
        }

        let end = "2026-02-01T00:00:00Z".parse()?;
        let sync_res = sync_sessions(&home, end, &Scope::User, Agent::Omp);
        match saas_fault {
            SaasFaultMode::Ok | SaasFaultMode::PartialReject => {
                tracker.always(
                    seed,
                    "saas_sync_ok_succeeds",
                    sync_res.is_ok(),
                    &format!("err={sync_res:?}"),
                );
                let payloads = saas_server.take_otlp();
                let all_spans_valid = payloads.iter().all(|p| {
                    p["resourceSpans"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .flat_map(|rs| {
                            rs["scopeSpans"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .flat_map(|ss| ss["spans"].as_array().into_iter().flatten())
                        })
                        .all(|span| {
                            let attrs = span["attributes"].as_array();
                            let has_op = attrs.is_some_and(|a| {
                                a.iter().any(|kv| {
                                    kv["key"] == "gen_ai.operation.name"
                                        && matches!(
                                            kv["value"]["stringValue"].as_str(),
                                            Some("invoke_agent" | "execute_tool")
                                        )
                                })
                            });
                            let has_agent = attrs.is_some_and(|a| {
                                a.iter().any(|kv| kv["key"] == "aigentrail.agent.id")
                            });
                            has_op && has_agent
                        })
                });
                tracker.always(
                    seed,
                    "saas_otlp_spans_always_have_required_attrs",
                    all_spans_valid,
                    "OTLP span missing gen_ai.operation.name or aigentrail.agent.id",
                );
                tracker.sometimes("saas_sync_ok_with_valid_otlp", !payloads.is_empty());
                tracker.sometimes("saas_sync_gzipped_otlp", saas_server.gzipped_count() > 0);
            }
            SaasFaultMode::Http400
            | SaasFaultMode::Http401
            | SaasFaultMode::Http429
            | SaasFaultMode::Http500 => {
                if inject_symlink_dir {
                    tracker.always(
                        seed,
                        "saas_sync_surfaces_http_error",
                        sync_res.is_err(),
                        &format!("fault={saas_fault:?} unexpectedly succeeded"),
                    );
                }
            }
            SaasFaultMode::TruncatedJson => {
                // OTLP POST only checks HTTP 2xx status; must never panic.
                tracker.always(seed, "saas_sync_truncated_no_panic", true, "");
            }
        }

        tracker.sometimes("saas_fault_400", saas_fault == SaasFaultMode::Http400);
        tracker.sometimes("saas_fault_429", saas_fault == SaasFaultMode::Http429);
        tracker.sometimes("saas_fault_500", saas_fault == SaasFaultMode::Http500);
        tracker.sometimes(
            "saas_fault_truncated_json",
            saas_fault == SaasFaultMode::TruncatedJson,
        );

        // 6. Exercise RingBuffer, BitSet64, and SlotMap invariants under seeded RNG.
        let mut ring = gentrail_local::structures::RingBuffer::with_capacity(4);
        for step in 0..10_u64 {
            ring.push(step);
        }
        tracker.always(
            seed,
            "ring_buffer_keeps_newest_bounded",
            ring.len() == 4 && ring.into_vec() == vec![6, 7, 8, 9],
            "ring buffer eviction invariant failed",
        );

        let mut bits = gentrail_local::structures::BitSet64::EMPTY;
        let b = (rng.next_u64() % 64) as usize;
        bits.set(b);
        tracker.always(
            seed,
            "bitset_set_and_clear",
            bits.contains(b) && bits.count() == 1,
            "bitset set invariant failed",
        );
        bits.clear(b);
        tracker.always(
            seed,
            "bitset_clear_empties",
            bits.is_empty(),
            "bitset clear invariant failed",
        );

        let mut slots = gentrail_local::structures::SlotMap::new();
        let k1 = slots.insert(seed);
        let removed = slots.remove(k1);
        let k2 = slots.insert(seed.wrapping_add(1));
        tracker.always(
            seed,
            "slotmap_rejects_stale_handle",
            removed == Some(seed)
                && slots.get(k1).is_none()
                && slots.get(k2) == Some(&seed.wrapping_add(1)),
            "slotmap generational handle invariant failed",
        );

        // 7. Verify synced models.dev pricing lookup across Anthropic, OpenAI, Google, and provider prefixes.
        let sample_model = *rng.choose(&[
            "claude-opus-5-5",
            "anthropic/claude-sonnet-4.6",
            "openai/gpt-6.1-sol",
            "gpt-5.4",
            "google/gemini-2.5-pro",
            "deepseek-v4-pro",
        ]);
        tracker.always(
            seed,
            "model_price_lookup_covers_major_providers",
            gentrail_local::model_prices::lookup(sample_model).is_some(),
            &format!("missing synced price for {sample_model}"),
        );

        // Emit structured pre-observability record for this seed.
        tracker.record_event(
            seed,
            "seed_run",
            json!({
                "agent": agent,
                "inject_claude": inject_claude,
                "inject_corrupt_jsonl": inject_corrupt_jsonl,
                "inject_bad_sqlite": inject_bad_sqlite,
                "inject_closed_wal_db": inject_closed_wal_db,
                "inject_readonly_dir": inject_readonly_dir,
                "inject_symlink_dir": inject_symlink_dir,
                "inject_stale_hook": inject_stale_hook,
                "inject_custom_harness": inject_custom_harness,
                "scan_ms": scan_ms,
                "coverage_status": cov_status,
                "skipped_files": skipped_files,
                "anomalies": anomalies,
                "replay_matched": matched,
                "saas_fault": saas_fault.as_str(),
                "saas_sync_ok": sync_res.is_ok(),
            }),
        );
    }

    tracker.record_event(
        0,
        "metrics",
        json!({
            "binary_size_bytes": binary_size_bytes,
            "swarm_wall_ms": swarm_start.elapsed().as_millis() as u64,
            "seeds": seed_count,
        }),
    );
    tracker.finish();
    Ok(())
}

// ============================================================================
// Stateful Frontier Explorer ("panning for gold" + save-scum branching),
// Leaky Generative Session/Fault Synthesizer, Metamorphic Conservation Laws,
// Time-Travel Rewind (`GENTRAIL_SWARM_STOP_AT`), and Real Go Ingestion Oracle
// (`GENTRAIL_ORACLE_BIN`).
// ============================================================================

const GEN_MODELS: [(&str, bool); 6] = [
    ("claude-sonnet-4-6", true),
    ("claude-opus-4-6", true),
    ("claude-opus-5-5", true),
    ("anthropic/claude-sonnet-4-6", true),
    ("gpt-5.4", false), // priced on PR #1734, may be unpriced on older main oracle
    ("experimental-unpriced-llm", false),
];

const GEN_TOOLS: [&str; 4] = ["bash", "read", "write", "grep"];

#[derive(Clone, Debug)]
struct GeneratedSession {
    id: String,
    model: &'static str,
    always_priced_on_main: bool,
    tool_calls: usize,
    failed_calls: usize,
    input_tokens: i64,
    output_tokens: i64,
    cache_read: i64,
    cache_write: i64,
    day_offset: u32,
}

impl GeneratedSession {
    fn total_tokens(&self) -> i64 {
        self.input_tokens + self.output_tokens + self.cache_read + self.cache_write
    }
}

#[derive(Clone, Debug)]
enum SimAction {
    WriteOmpSession {
        slot: u8,
        model_idx: usize,
        tool_calls: usize,
        fail_first: bool,
        input_tokens: i64,
        output_tokens: i64,
        cache_read: i64,
        cache_write: i64,
        day_offset: u32,
    },
    AppendCorruptNoise {
        slot: u8,
    },
    WriteClosedWalAgyDb {
        readonly_dir: bool,
    },
    ToggleHooks {
        agent_idx: usize,
        install: bool,
    },
    SetSaasFault {
        mode: SaasFaultMode,
    },
    RunScan,
    RunHistoryImport {
        all_history: bool,
    },
    RunDoctorAndFeedback,
}

impl SimAction {
    fn name(&self) -> &'static str {
        match self {
            Self::WriteOmpSession { .. } => "write_omp_session",
            Self::AppendCorruptNoise { .. } => "append_corrupt_noise",
            Self::WriteClosedWalAgyDb { .. } => "write_closed_wal_agy_db",
            Self::ToggleHooks { .. } => "toggle_hooks",
            Self::SetSaasFault { .. } => "set_saas_fault",
            Self::RunScan => "run_scan",
            Self::RunHistoryImport { all_history: true } => "history_import_all",
            Self::RunHistoryImport { all_history: false } => "history_import_30d",
            Self::RunDoctorAndFeedback => "doctor_and_feedback",
        }
    }

    fn random(rng: &mut Rng) -> Self {
        match rng.gen_range(12) {
            0..=3 => Self::WriteOmpSession {
                slot: rng.gen_range(5) as u8,
                model_idx: rng.gen_usize(GEN_MODELS.len()),
                tool_calls: 1 + rng.gen_usize(3),
                fail_first: rng.gen_bool(1, 3),
                input_tokens: 100 + rng.gen_range(20_000) as i64,
                output_tokens: 50 + rng.gen_range(8_000) as i64,
                cache_read: if rng.gen_bool(2, 3) {
                    100 + rng.gen_range(15_000) as i64
                } else {
                    0
                },
                cache_write: if rng.gen_bool(1, 2) {
                    50 + rng.gen_range(5_000) as i64
                } else {
                    0
                },
                // Mix recent (0..25d), boundary (29..31d), and old backfill (35..45d).
                day_offset: match rng.gen_range(5) {
                    0..=2 => rng.gen_range(25) as u32,
                    3 => 29 + rng.gen_range(2) as u32,
                    _ => 35 + rng.gen_range(10) as u32,
                },
            },
            4 => Self::AppendCorruptNoise {
                slot: rng.gen_range(5) as u8,
            },
            5 => Self::WriteClosedWalAgyDb {
                readonly_dir: rng.gen_bool(1, 2),
            },
            6 => Self::ToggleHooks {
                agent_idx: rng.gen_usize(HARNESSES.len()),
                install: rng.gen_bool(2, 3),
            },
            7 => {
                let modes = [
                    SaasFaultMode::Ok,
                    SaasFaultMode::Ok,
                    SaasFaultMode::PartialReject,
                    SaasFaultMode::Http429,
                    SaasFaultMode::Http500,
                ];
                Self::SetSaasFault {
                    mode: *rng.choose(&modes),
                }
            }
            8 => Self::RunScan,
            9 | 10 => Self::RunHistoryImport {
                all_history: rng.gen_bool(1, 2),
            },
            _ => Self::RunDoctorAndFeedback,
        }
    }
}

struct WorldState {
    sessions: BTreeMap<u8, GeneratedSession>,
    checkpointed_slots: BTreeSet<(u8, bool)>,
    modified_after_checkpoint: BTreeSet<u8>,
    has_corrupt_noise: bool,
    has_closed_wal: bool,
    hooks_installed: bool,
    saas_mode: SaasFaultMode,
    features: BitSet64,
    last_captured_otlp: Vec<Value>,
}

impl WorldState {
    fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            checkpointed_slots: BTreeSet::new(),
            modified_after_checkpoint: BTreeSet::new(),
            has_corrupt_noise: false,
            has_closed_wal: false,
            hooks_installed: false,
            saas_mode: SaasFaultMode::Ok,
            features: BitSet64::EMPTY,
            last_captured_otlp: Vec::new(),
        }
    }

    fn invalidate_slot(&mut self, slot: u8) -> bool {
        let old_len = self.checkpointed_slots.len();
        self.checkpointed_slots.retain(|(s, _)| *s != slot);
        self.checkpointed_slots.len() != old_len
    }

    fn expected_in_window(&self, all_history: bool) -> (usize, usize, i64, bool) {
        let mut sessions = 0usize;
        let mut tool_calls = 0usize;
        let mut tokens = 0i64;
        let mut has_main_priced = false;
        for s in self.sessions.values() {
            if !all_history && s.day_offset >= 30 {
                continue;
            }
            sessions += 1;
            tool_calls += s.tool_calls;
            tokens += s.total_tokens();
            if s.always_priced_on_main {
                has_main_priced = true;
            }
        }
        (sessions, tool_calls, tokens, has_main_priced)
    }

    fn expected_import_in_window(
        &self,
        all_history: bool,
    ) -> (usize, usize, usize, i64, bool, Vec<u8>) {
        let mut pending_sessions = 0usize;
        let mut skipped_resumed = 0usize;
        let mut pending_tool_calls = 0usize;
        let mut pending_tokens = 0i64;
        let mut has_main_priced = false;
        let mut pending_slots = Vec::new();
        for (&slot, s) in &self.sessions {
            if !all_history && s.day_offset >= 30 {
                continue;
            }
            if self.checkpointed_slots.contains(&(slot, all_history)) {
                skipped_resumed += 1;
                continue;
            }
            pending_sessions += 1;
            pending_tool_calls += s.tool_calls;
            pending_tokens += s.total_tokens();
            if s.always_priced_on_main {
                has_main_priced = true;
            }
            pending_slots.push(slot);
        }
        (
            pending_sessions,
            skipped_resumed,
            pending_tool_calls,
            pending_tokens,
            has_main_priced,
            pending_slots,
        )
    }
}

fn format_omp_session_jsonl(
    sess: &GeneratedSession,
    secret_email: &str,
    dropped_canary: &str,
    ts_rfc3339: &str,
) -> String {
    let mut lines = Vec::new();
    lines.push(
        json!({
            "type": "session",
            "id": sess.id,
            "cwd": "/work/sim-project"
        })
        .to_string(),
    );
    let mut content = Vec::new();
    for i in 0..sess.tool_calls {
        let tool_name = GEN_TOOLS[i % GEN_TOOLS.len()];
        content.push(json!({
            "type": "toolCall",
            "id": format!("{}-call-{i}", sess.id),
            "name": tool_name,
            "arguments": {
                "command": format!("echo /home/victim/repo {secret_email} step={i}"),
                "notes": dropped_canary,
            }
        }));
    }
    lines.push(
        json!({
            "type": "message",
            "timestamp": ts_rfc3339,
            "message": {
                "role": "assistant",
                "model": sess.model,
                "usage": {
                    "input": sess.input_tokens,
                    "output": sess.output_tokens,
                    "cacheRead": sess.cache_read,
                    "cacheWrite": sess.cache_write,
                },
                "content": content,
            }
        })
        .to_string(),
    );
    if sess.failed_calls > 0 {
        lines.push(
            json!({
                "type": "message",
                "timestamp": ts_rfc3339,
                "message": {
                    "role": "toolResult",
                    "toolCallId": format!("{}-call-0", sess.id),
                    "isError": true,
                }
            })
            .to_string(),
        );
    }
    lines.join("\n") + "\n"
}

fn write_omp_session_file(
    home: &Path,
    slot: u8,
    sess: &GeneratedSession,
    secret_email: &str,
    dropped_canary: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = home.join(".omp/agent/sessions");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("slot-{slot}.jsonl"));
    let prev_mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
    // Place timestamps and file mtime cleanly at `now - day_offset` (minus 1h
    // margin for day_offset < 30 so 29d stays strictly inside a 30d window).
    let now = SystemTime::now();
    let offset_secs = u64::from(sess.day_offset) * 86_400 + 3600;
    let mut target_time = now
        .checked_sub(Duration::from_secs(offset_secs))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    if prev_mtime == Some(target_time) {
        target_time += Duration::from_secs(1);
    }
    let dt: chrono::DateTime<chrono::Utc> = target_time.into();
    let body = format_omp_session_jsonl(sess, secret_email, dropped_canary, &dt.to_rfc3339());
    let file = fs::File::create(&path)?;
    {
        let mut w = std::io::BufWriter::new(&file);
        w.write_all(body.as_bytes())?;
        w.flush()?;
    }
    file.set_modified(target_time)?;
    Ok(())
}

fn summarize_otlp_payloads(payloads: &[Value]) -> (usize, usize, i64, bool, bool) {
    let mut tool_spans = 0usize;
    let mut usage_spans = 0usize;
    let mut usage_tokens = 0i64;
    let mut all_usage_have_marker = true;
    let mut all_spans_have_agent = true;

    for payload in payloads {
        for rs in payload["resourceSpans"].as_array().into_iter().flatten() {
            for ss in rs["scopeSpans"].as_array().into_iter().flatten() {
                for span in ss["spans"].as_array().into_iter().flatten() {
                    let attrs = span["attributes"].as_array();
                    let get_str = |key: &str| -> Option<&str> {
                        attrs?.iter().find_map(|kv| {
                            (kv["key"] == key)
                                .then(|| kv["value"]["stringValue"].as_str())
                                .flatten()
                        })
                    };
                    let get_int = |key: &str| -> i64 {
                        attrs
                            .and_then(|a| {
                                a.iter().find_map(|kv| {
                                    (kv["key"] == key).then(|| {
                                        kv["value"]["intValue"]
                                            .as_str()
                                            .and_then(|s| s.parse::<i64>().ok())
                                            .or_else(|| kv["value"]["intValue"].as_i64())
                                    })
                                })
                            })
                            .flatten()
                            .unwrap_or(0)
                    };
                    if get_str("aigentrail.agent.id").is_none() {
                        all_spans_have_agent = false;
                    }
                    if get_str("openinference.span.kind") == Some("TOOL")
                        || get_str("gen_ai.operation.name") == Some("execute_tool")
                    {
                        tool_spans += 1;
                    } else if span["name"].as_str() == Some("Model usage") {
                        usage_spans += 1;
                        if get_str("gentrail.usage.record") != Some("true")
                            || get_str("gen_ai.request.model").unwrap_or("").is_empty()
                        {
                            all_usage_have_marker = false;
                        }
                        usage_tokens += get_int("gen_ai.usage.input_tokens")
                            + get_int("gen_ai.usage.output_tokens")
                            + get_int("gentrail.usage.cache_read_tokens")
                            + get_int("gentrail.usage.cache_write_5m_tokens")
                            + get_int("gentrail.usage.cache_write_1h_tokens");
                    }
                }
            }
        }
    }

    (
        tool_spans,
        usage_spans,
        usage_tokens,
        all_usage_have_marker,
        all_spans_have_agent,
    )
}

fn invoke_real_go_oracle(oracle_bin: &Path, payloads: &[Value]) -> Result<Value, String> {
    let mut child = Command::new(oracle_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn otlp-oracle {}: {e}", oracle_bin.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        for p in payloads {
            let line = serde_json::to_string(p).map_err(|e| format!("encode otlp: {e}"))?;
            stdin
                .write_all(line.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"))
                .map_err(|e| format!("write oracle stdin: {e}"))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait otlp-oracle: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "otlp-oracle exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("decode oracle json: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn execute_sim_action(
    home: &Path,
    seed: u64,
    step: usize,
    action: &SimAction,
    world: &mut WorldState,
    saas_server: &FaultSaasServer,
    secret_email: &str,
    dropped_canary: &str,
    oracle_bin: Option<&Path>,
    tracker: &mut SimTracker,
) -> TestResult {
    let started = Instant::now();
    let mut step_ok = true;
    let mut detail = json!({});

    match action {
        SimAction::WriteOmpSession {
            slot,
            model_idx,
            tool_calls,
            fail_first,
            input_tokens,
            output_tokens,
            cache_read,
            cache_write,
            day_offset,
        } => {
            let (model, always_priced_on_main) = GEN_MODELS[*model_idx % GEN_MODELS.len()];
            let sess = GeneratedSession {
                id: format!("omp-sim-{seed}-slot-{slot}"),
                model,
                always_priced_on_main,
                tool_calls: *tool_calls,
                failed_calls: usize::from(*fail_first),
                input_tokens: *input_tokens,
                output_tokens: *output_tokens,
                cache_read: *cache_read,
                cache_write: *cache_write,
                day_offset: *day_offset,
            };
            write_omp_session_file(home, *slot, &sess, secret_email, dropped_canary)?;
            world.sessions.insert(*slot, sess);
            if world.invalidate_slot(*slot) {
                world.modified_after_checkpoint.insert(*slot);
            }
            world.features.set(0);
            if *day_offset >= 30 {
                world.features.set(11);
            }
            if !always_priced_on_main {
                world.features.set(10);
            }
            detail = json!({
                "slot": slot,
                "model": model,
                "tool_calls": tool_calls,
                "day_offset": day_offset,
            });
        }
        SimAction::AppendCorruptNoise { slot } => {
            let dir = home.join(".omp/agent/sessions");
            fs::create_dir_all(&dir)?;
            let path = dir.join(format!("slot-{slot}.jsonl"));
            let prev_mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?;
            file.write_all(b"{corrupt truncated json \0\n")?;
            file.flush()?;
            if let Some(m) = prev_mtime {
                let _ = file.set_modified(m);
            }
            if world.invalidate_slot(*slot) {
                world.modified_after_checkpoint.insert(*slot);
            }
            world.has_corrupt_noise = true;
            world.features.set(1);
            detail = json!({ "slot": slot });
        }
        SimAction::WriteClosedWalAgyDb { readonly_dir } => {
            let agy_dir = home.join(".gemini/antigravity-cli/conversations");
            #[cfg(unix)]
            if agy_dir.exists() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&agy_dir, fs::Permissions::from_mode(0o755));
            }
            fs::create_dir_all(&agy_dir)?;
            let db_path = agy_dir.join("sim_closed_wal.db");
            let _ = fs::remove_file(&db_path);
            let conn = rusqlite::Connection::open(&db_path)?;
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")?;
            conn.execute_batch(include_str!("fixtures/agy.sql"))?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            drop(conn);
            #[cfg(unix)]
            if *readonly_dir {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&agy_dir, fs::Permissions::from_mode(0o555))?;
            }
            world.has_closed_wal = true;
            world.features.set(2);
            detail = json!({ "readonly_dir": readonly_dir });
        }
        SimAction::ToggleHooks { agent_idx, install } => {
            let agent = HARNESSES[*agent_idx % HARNESSES.len()];
            fs::create_dir_all(home.join(".config/gentrail"))?;
            fs::write(
                home.join(".config/gentrail/rules.json"),
                serde_json::to_vec(&json!({
                    "rules": [{
                        "name": "Block frontier tool",
                        "action": "BLOCK",
                        "message": "Blocked in frontier sim",
                        "condition": { "cel": "e.tool_name == 'FrontierBoom'" }
                    }]
                }))?,
            )?;
            let subcmd = if *install { "install" } else { "remove" };
            let mut args = vec!["hooks", subcmd, "--agent", agent, "--scope", "user"];
            if *install {
                args.extend(["--mode", "enforce"]);
            }
            let home_str = home.to_string_lossy().into_owned();
            args.extend(["--home", &home_str]);
            let out = run_bin(home, &args, None)?;
            step_ok = out.status.success();
            tracker.always(
                seed,
                "frontier_hooks_toggle_succeeds",
                step_ok,
                &format!(
                    "step={step} {subcmd} {agent}: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            );
            if *install {
                world.hooks_installed = true;
                world.features.set(3);
            } else {
                world.hooks_installed = false;
            }
            detail = json!({ "agent": agent, "subcmd": subcmd });
        }
        SimAction::SetSaasFault { mode } => {
            world.saas_mode = *mode;
            saas_server.set_mode(*mode);
            world.features.set(4);
            detail = json!({ "mode": mode.as_str() });
        }
        SimAction::RunScan => {
            let home_str = home.to_string_lossy().into_owned();
            let now_rfc3339 = chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339();
            let out = run_bin(
                home,
                &[
                    "scan",
                    "--scope",
                    "user",
                    "--as-of",
                    &now_rfc3339,
                    "--json",
                    "--home",
                    &home_str,
                ],
                None,
            )?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            step_ok = out.status.success();
            tracker.always(
                seed,
                "frontier_scan_never_aborts",
                step_ok,
                &format!("step={step} stderr={stderr}"),
            );
            tracker.always(
                seed,
                "frontier_scan_never_leaks_secrets",
                !stdout.contains(secret_email)
                    && !stdout.contains(dropped_canary)
                    && !stderr.contains(dropped_canary),
                "secret or canary leaked in scan output",
            );
            let parsed: Value = serde_json::from_slice(&out.stdout)?;
            let (_, expected_calls_30d, _, _) = world.expected_in_window(false);
            let scanned_omp_calls = parsed["omp"]["tool_calls"].as_u64().unwrap_or(0) as usize;
            tracker.always(
                seed,
                "frontier_scan_conserves_omp_tool_calls",
                scanned_omp_calls == expected_calls_30d,
                &format!(
                    "step={step} scanned_omp_calls={scanned_omp_calls} expected={expected_calls_30d}"
                ),
            );
            if parsed["coverage"]["invalid_records"].as_u64().unwrap_or(0) > 0 {
                world.features.set(5);
            }
            detail = json!({
                "scanned_omp_calls": scanned_omp_calls,
                "expected_omp_calls": expected_calls_30d,
            });
        }
        SimAction::RunHistoryImport { all_history } => {
            let conn = Connection::new(
                Agent::Omp,
                &saas_server.addr,
                "frontier-key",
                None,
                WhenUnreachable::Allow,
            )?;
            conn.save(home)?;
            saas_server.set_mode(world.saas_mode);
            let _ = saas_server.take_otlp();

            let window_days = if *all_history { None } else { Some(30) };
            let gz_before = saas_server.gzipped_count();
            let res = import_history(home, Agent::Omp, false, window_days);
            let gz_delta = saas_server.gzipped_count().saturating_sub(gz_before);
            let payloads = saas_server.take_otlp();
            let (
                exp_sessions,
                exp_skipped_resumed,
                exp_calls,
                exp_tokens,
                has_main_priced,
                pending_slots,
            ) = world.expected_import_in_window(*all_history);

            match world.saas_mode {
                SaasFaultMode::Ok => {
                    step_ok = res.is_ok();
                    tracker.always(
                        seed,
                        "frontier_import_ok_succeeds",
                        step_ok,
                        &format!("step={step} err={res:?}"),
                    );
                    if let Ok(rep) = &res {
                        tracker.always(
                            seed,
                            "frontier_import_counts_match_ground_truth",
                            rep.sessions_found == exp_sessions
                                && rep.sessions_skipped_resumed == exp_skipped_resumed
                                && rep.tool_calls_found == exp_calls
                                && rep.spans_rejected == 0
                                && rep.spans_accepted == rep.spans_submitted
                                && (exp_sessions == 0
                                    || (gz_delta >= 1 && rep.compressed_bytes_sent > 0))
                                && (exp_sessions > 0
                                    || (rep.batches_sent == 0 && rep.compressed_bytes_sent == 0)),
                            &format!(
                                "step={step} rep={rep:?} exp_sessions={exp_sessions} exp_skipped={exp_skipped_resumed} exp_calls={exp_calls} gz_delta={gz_delta}"
                            ),
                        );
                        tracker.sometimes("frontier_import_gzip_used", gz_delta > 0);
                        tracker.sometimes(
                            "frontier_import_resume_skipped",
                            exp_skipped_resumed > 0
                                && rep.sessions_skipped_resumed == exp_skipped_resumed,
                        );
                        tracker.sometimes(
                            "frontier_import_resume_idempotent_noop",
                            exp_skipped_resumed > 0 && exp_sessions == 0 && rep.batches_sent == 0,
                        );
                    }
                    let (otlp_tools, otlp_usage, otlp_tokens, all_markers, all_agents) =
                        summarize_otlp_payloads(&payloads);
                    let raw_otlp = serde_json::to_string(&payloads)?;
                    tracker.always(
                        seed,
                        "frontier_otlp_conserves_tool_calls_and_tokens",
                        otlp_tools == exp_calls
                            && otlp_tokens == exp_tokens
                            && otlp_usage == exp_sessions
                            && all_markers
                            && all_agents,
                        &format!(
                            "step={step} otlp_tools={otlp_tools} exp_calls={exp_calls} otlp_tokens={otlp_tokens} exp_tokens={exp_tokens} otlp_usage={otlp_usage} exp_sessions={exp_sessions} markers={all_markers} agents={all_agents}"
                        ),
                    );
                    tracker.always(
                        seed,
                        "frontier_otlp_redacts_pii_home_and_dropped_keys",
                        !raw_otlp.contains(secret_email)
                            && !raw_otlp.contains("/home/victim/")
                            && !raw_otlp.contains(dropped_canary),
                        "secret email, raw /home/ path, or dropped notes canary leaked into OTLP",
                    );
                    world.features.set(6);
                    if exp_skipped_resumed > 0 {
                        world.features.set(13);
                    }
                    let mut reuploaded_modified = false;
                    for slot in &pending_slots {
                        world.checkpointed_slots.insert((*slot, *all_history));
                        if world.modified_after_checkpoint.remove(slot) {
                            reuploaded_modified = true;
                        }
                    }
                    if reuploaded_modified {
                        world.features.set(14);
                    }
                    tracker.sometimes(
                        "frontier_import_reuploaded_modified_slot",
                        reuploaded_modified,
                    );
                    tracker.sometimes("frontier_import_conserved_tokens", exp_tokens > 0);

                    // Real Go `aigentrail` ingestion + riskreport oracle verification (no mocks!).
                    if let Some(bin) = oracle_bin
                        && !payloads.is_empty()
                    {
                        let once = invoke_real_go_oracle(bin, &payloads)?;
                        let decode_errs = once["decode_errors"].as_array().map_or(0, Vec::len);
                        let dropped = once["dropped_spans"].as_u64().unwrap_or(99);
                        let conflicts = once["identity_conflicts"].as_u64().unwrap_or(99);
                        // Older oracles reported tool invocations under "tasks".
                        let invocations = once["invocations"]
                            .as_u64()
                            .or_else(|| once["tasks"].as_u64())
                            .unwrap_or(0) as usize;
                        let home_tasks = once["home_tasks"].as_u64();
                        let o_calls = once["tool_calls"].as_u64().unwrap_or(0) as usize;
                        let o_tokens = once["tokens"].as_i64().unwrap_or(0);
                        let o_spend = once["spend_usd"].as_f64().unwrap_or(0.0);
                        tracker.always(
                            seed,
                            "real_go_oracle_conserves_tasks_calls_tokens_and_spend",
                            decode_errs == 0
                                && dropped == 0
                                && conflicts == 0
                                && invocations == exp_calls
                                && home_tasks.is_none_or(|n| n == exp_sessions as u64)
                                && o_calls == exp_calls
                                && o_tokens == exp_tokens
                                && (!has_main_priced || o_spend > 0.0),
                            &format!(
                                "step={step} oracle={once} exp_calls={exp_calls} exp_tokens={exp_tokens} has_main_priced={has_main_priced}"
                            ),
                        );

                        // Replay the exact same payloads twice to verify idempotence.
                        let mut doubled = payloads.clone();
                        doubled.extend(payloads.iter().cloned());
                        let twice = invoke_real_go_oracle(bin, &doubled)?;
                        let idem_ok = twice["tasks"] == once["tasks"]
                            && twice["tool_calls"] == once["tool_calls"]
                            && twice["tokens"] == once["tokens"]
                            && (twice["spend_usd"].as_f64().unwrap_or(0.0) - o_spend).abs() < 1e-12
                            && twice["duplicate_traces"].as_u64().unwrap_or(0)
                                == once["unique_traces"].as_u64().unwrap_or(0);
                        tracker.always(
                            seed,
                            "real_go_oracle_reimport_is_idempotent",
                            idem_ok,
                            &format!("step={step} once={once} twice={twice}"),
                        );
                        world.features.set(9);
                        world.features.set(12);
                        tracker.sometimes("real_go_oracle_verified", true);
                    }
                    world.last_captured_otlp = payloads;
                    detail = json!({
                        "all_history": all_history,
                        "sessions": exp_sessions,
                        "skipped_resumed": exp_skipped_resumed,
                        "tool_calls": exp_calls,
                        "tokens": exp_tokens,
                    });
                }
                SaasFaultMode::PartialReject => {
                    step_ok = res.is_ok();
                    if let Ok(rep) = &res {
                        tracker.always(
                            seed,
                            "frontier_partial_reject_counts_and_skips_match",
                            rep.sessions_found == exp_sessions
                                && rep.sessions_skipped_resumed == exp_skipped_resumed,
                            &format!(
                                "step={step} rep={rep:?} exp_sessions={exp_sessions} exp_skipped={exp_skipped_resumed}"
                            ),
                        );
                        if exp_calls > 0 {
                            tracker.always(
                                seed,
                                "frontier_partial_reject_counts_rejected_spans",
                                rep.spans_rejected >= 1
                                    && rep.spans_accepted + rep.spans_rejected
                                        == rep.spans_submitted,
                                &format!("step={step} rep={rep:?}"),
                            );
                            world.features.set(8);
                            tracker.sometimes("frontier_partial_reject_observed", true);
                        }
                    }
                    // PartialReject must NOT checkpoint any pending session; `world.checkpointed_slots` stays unchanged.
                    detail = json!({ "mode": "partial_reject", "res_ok": step_ok, "pending": exp_sessions });
                }
                _ => {
                    step_ok = if exp_calls > 0 {
                        res.is_err()
                    } else {
                        res.is_ok()
                    };
                    tracker.always(
                        seed,
                        "frontier_import_surfaces_http_faults",
                        step_ok,
                        &format!(
                            "step={step} mode={:?} exp_calls={exp_calls} res={res:?}",
                            world.saas_mode
                        ),
                    );
                    // HTTP 429/500 faults must NOT checkpoint any pending session; `world.checkpointed_slots` stays unchanged.
                    world.features.set(7);
                    tracker.sometimes("frontier_import_fault_handled", exp_calls > 0);
                    detail = json!({ "mode": world.saas_mode.as_str(), "exp_calls": exp_calls });
                }
            }
        }
        SimAction::RunDoctorAndFeedback => {
            let home_str = home.to_string_lossy().into_owned();
            let doc = run_bin(
                home,
                &["doctor", "--scope", "user", "--json", "--home", &home_str],
                None,
            )?;
            let fb = run_bin(
                home,
                &[
                    "feedback",
                    "--scope",
                    "user",
                    "--stdout",
                    "--note",
                    "frontier-check",
                    "--home",
                    &home_str,
                ],
                None,
            )?;
            let fb_out = String::from_utf8_lossy(&fb.stdout);
            step_ok = doc.status.success() && fb.status.success();
            tracker.always(
                seed,
                "frontier_doctor_and_feedback_safe",
                step_ok && !fb_out.contains(dropped_canary) && !fb_out.contains(secret_email),
                "doctor/feedback failed or leaked canary",
            );
            detail =
                json!({ "doctor_ok": doc.status.success(), "feedback_ok": fb.status.success() });
        }
    }

    tracker.record_step(
        seed,
        step,
        action.name(),
        started.elapsed().as_millis() as u64,
        step_ok,
        detail,
    );
    Ok(())
}

// Integration: Antithesis-style stateful frontier explorer ("panning for gold" +
// save-scum action replay branching), leaky synthetic session/fault generator,
// metamorphic split/window laws, time-travel rewind (`GENTRAIL_SWARM_STOP_AT`),
// and optional live cross-repo verification via `GENTRAIL_ORACLE_BIN`.
#[test]
fn dst_stateful_frontier_conservation_and_oracle() -> TestResult {
    let (base_seed, raw_seeds) = swarm_config(18);
    let branch_count = raw_seeds.clamp(12, 200);
    let rewind = RewindConfig::from_env();
    let oracle_bin = std::env::var_os("GENTRAIL_ORACLE_BIN").map(std::path::PathBuf::from);

    let mut tracker = SimTracker::from_env();
    let saas_server = FaultSaasServer::start()?;
    let mut frontier: Frontier<SimAction> = Frontier::with_capacity(16);
    let started = Instant::now();

    for offset in 0..branch_count {
        let seed = base_seed.wrapping_add(offset);
        let mut rng = Rng::new(seed);
        let dir = TempDir::new()?;
        let home = dir.path().canonicalize()?;
        let secret_email = format!("victim.{seed}@secret.invalid");
        let dropped_canary = format!("DROPPED_NOTES_CANARY_{seed}");

        // Save-scum + branch from high-scoring frontier states half the time once
        // nuggets of gold exist, reproducing the exact prefix via action replay.
        let mut plan: Vec<SimAction> = if offset > 0 && rng.gen_bool(1, 2) {
            if let Some(parent) = frontier.pick_branch(&mut rng) {
                let mut actions = parent.actions;
                // Cap replay depth so branches stay fast while still reaching deep quests.
                if actions.len() > 8 {
                    actions.truncate(8);
                }
                let extra = 3 + rng.gen_usize(3);
                for _ in 0..extra {
                    actions.push(SimAction::random(&mut rng));
                }
                actions
            } else {
                (0..7).map(|_| SimAction::random(&mut rng)).collect()
            }
        } else {
            (0..7).map(|_| SimAction::random(&mut rng)).collect()
        };

        // Ensure every branch ends with an observation or import step so mutations are checked.
        if offset % 3 == 0 {
            let all_history = offset % 6 == 0;
            plan.push(SimAction::SetSaasFault {
                mode: SaasFaultMode::Ok,
            });
            plan.push(SimAction::RunHistoryImport { all_history });
            // Immediate second import verifies checkpoint resume idempotence (zero re-uploads).
            plan.push(SimAction::RunHistoryImport { all_history });
        } else if offset % 3 == 1 {
            plan.push(SimAction::SetSaasFault {
                mode: SaasFaultMode::PartialReject,
            });
            plan.push(SimAction::RunHistoryImport { all_history: true });
            // Clean follow-up proves PartialReject never checkpointed rejected batches.
            plan.push(SimAction::SetSaasFault {
                mode: SaasFaultMode::Ok,
            });
            plan.push(SimAction::RunHistoryImport { all_history: true });
        } else {
            plan.push(SimAction::RunScan);
        }

        let mut world = WorldState::new();
        let mut executed = Vec::with_capacity(plan.len());

        for (step, action) in plan.iter().enumerate() {
            execute_sim_action(
                &home,
                seed,
                step,
                action,
                &mut world,
                &saas_server,
                &secret_email,
                &dropped_canary,
                oracle_bin.as_deref(),
                &mut tracker,
            )?;
            executed.push(action.clone());

            let (kept, score, novel) =
                frontier.consider(seed, &executed, world.features, step as u64);
            tracker.sometimes("frontier_saved_nugget", kept && novel > 0);
            if kept && novel > 0 {
                tracker.record_event(
                    seed,
                    "frontier_nugget",
                    json!({
                        "step": step,
                        "action": action.name(),
                        "score": score,
                        "novel_bits": novel,
                        "total_features": frontier.seen_features().count(),
                    }),
                );
            }

            if seed == base_seed && rewind.should_stop(step) {
                let manifest = json!({
                    "seed": seed,
                    "step": step,
                    "actions": executed.iter().map(SimAction::name).collect::<Vec<_>>(),
                    "features_bits": world.features.bits(),
                    "captured_otlp_batches": world.last_captured_otlp.len(),
                    "reproduce_cmd": format!(
                        "GENTRAIL_SWARM_SEED={seed} GENTRAIL_SWARM_SEEDS=1 GENTRAIL_SWARM_STOP_AT={step} cargo test --test dst_swarm dst_stateful_frontier_conservation_and_oracle"
                    ),
                });
                let preserved = rewind.preserve_snapshot(&home, seed, step, manifest)?;
                tracker.record_event(
                    seed,
                    "rewind_snapshot",
                    json!({ "step": step, "path": preserved.display().to_string() }),
                );
                // Restore write permission on agy dir before TempDir drop.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(
                        home.join(".gemini/antigravity-cli/conversations"),
                        fs::Permissions::from_mode(0o755),
                    );
                }
                return Ok(());
            }
        }

        // Restore write permission on agy dir before TempDir drop.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(
                home.join(".gemini/antigravity-cli/conversations"),
                fs::Permissions::from_mode(0o755),
            );
        }
    }

    // Metamorphic law 1: file-split / directory-order invariance for `scan`
    // + Metamorphic law 2: `--days` monotonicity (`7d <= 30d <= all`).
    {
        let mut rng = Rng::new(base_seed ^ 0xA11CE);
        let dir_a = TempDir::new()?;
        let dir_b = TempDir::new()?;
        let home_a = dir_a.path().canonicalize()?;
        let home_b = dir_b.path().canonicalize()?;

        let day_offsets = [2_u32, 15, 40];
        for (idx, day_offset) in day_offsets.iter().copied().enumerate() {
            let sess = GeneratedSession {
                id: format!("meta-sess-{idx}"),
                model: GEN_MODELS[idx % GEN_MODELS.len()].0,
                always_priced_on_main: true,
                tool_calls: 1 + rng.gen_usize(3),
                failed_calls: usize::from(idx == 1),
                input_tokens: 500 + (idx as i64) * 300,
                output_tokens: 200,
                cache_read: 100,
                cache_write: 50,
                day_offset,
            };
            let now = SystemTime::now();
            let target_time = now
                .checked_sub(Duration::from_secs(u64::from(day_offset) * 86_400 + 3600))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let dt: chrono::DateTime<chrono::Utc> = target_time.into();
            let body = format_omp_session_jsonl(
                &sess,
                "meta@secret.invalid",
                "META_CANARY",
                &dt.to_rfc3339(),
            );

            // Layout A: flat files in ascending order.
            let dir_sessions_a = home_a.join(".omp/agent/sessions");
            fs::create_dir_all(&dir_sessions_a)?;
            let pa = dir_sessions_a.join(format!("a-{idx}.jsonl"));
            let fa = fs::File::create(&pa)?;
            (&fa).write_all(body.as_bytes())?;
            fa.set_modified(target_time)?;

            // Layout B: nested subdirectories in reverse alphabetical order.
            let dir_sessions_b = home_b
                .join(".omp/agent/sessions")
                .join(format!("z-sub-{}", 9 - idx));
            fs::create_dir_all(&dir_sessions_b)?;
            let pb = dir_sessions_b.join(format!("z-{}.jsonl", 9 - idx));
            let fb = fs::File::create(&pb)?;
            (&fb).write_all(body.as_bytes())?;
            fb.set_modified(target_time)?;
        }

        let as_of = chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339();
        let scan_a = run_bin(
            &home_a,
            &[
                "scan",
                "--scope",
                "user",
                "--as-of",
                &as_of,
                "--json",
                "--home",
                &home_a.to_string_lossy(),
            ],
            None,
        )?;
        let scan_b = run_bin(
            &home_b,
            &[
                "scan",
                "--scope",
                "user",
                "--as-of",
                &as_of,
                "--json",
                "--home",
                &home_b.to_string_lossy(),
            ],
            None,
        )?;
        let ja: Value = serde_json::from_slice(&scan_a.stdout)?;
        let jb: Value = serde_json::from_slice(&scan_b.stdout)?;
        tracker.always(
            base_seed,
            "metamorphic_scan_layout_invariance",
            ja["omp"] == jb["omp"],
            &format!("layout A={} layout B={}", ja["omp"], jb["omp"]),
        );

        let d7 = import_history(&home_a, Agent::Omp, true, Some(7))?;
        let d30 = import_history(&home_a, Agent::Omp, true, Some(30))?;
        let dall = import_history(&home_a, Agent::Omp, true, None)?;
        tracker.always(
            base_seed,
            "metamorphic_days_window_monotonic",
            d7.sessions_found <= d30.sessions_found
                && d30.sessions_found <= dall.sessions_found
                && d7.tool_calls_found <= d30.tool_calls_found
                && d30.tool_calls_found <= dall.tool_calls_found
                && d7.sessions_found == 1
                && d30.sessions_found == 2
                && dall.sessions_found == 3,
            &format!("d7={d7:?} d30={d30:?} dall={dall:?}"),
        );
    }

    tracker.sometimes(
        "frontier_branched_from_checkpoint",
        frontier.branches_forked() > 0,
    );
    tracker.record_event(
        0,
        "frontier_metrics",
        json!({
            "branches": branch_count,
            "branches_forked": frontier.branches_forked(),
            "frontier_size": frontier.len(),
            "distinct_features": frontier.seen_features().count(),
            "wall_ms": started.elapsed().as_millis() as u64,
            "oracle_enabled": oracle_bin.is_some(),
        }),
    );
    tracker.finish();
    Ok(())
}

#[test]
fn codex_import_observes_native_rollouts_scope_and_event_time() -> TestResult {
    use gentrail_local::saas::{ImportOptions, sync_sessions_with_options};
    let tmp = TempDir::new()?;
    let server = FaultSaasServer::start()?;
    Connection::new(
        Agent::Codex,
        &server.addr,
        "fixture",
        None,
        WhenUnreachable::Block,
    )?
    .save(tmp.path())?;
    let dir = tmp.path().join(".codex/sessions/2026/12/22");
    fs::create_dir_all(&dir)?;
    let start = "2026-12-21T12:00:00Z";
    let now = "2026-12-22T11:01:10Z";
    let later = "2026-12-22T12:30:00Z";
    let end = "2026-12-22T12:00:00Z".parse::<chrono::DateTime<chrono::Utc>>()?;
    let usage = |at: &str, total: i64| {
        json!({"timestamp":at,"type":"event_msg","payload":{
        "type":"token_count","info":{"last_token_usage":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":250,"reasoning_output_tokens":100},
        "total_token_usage":{"total_tokens":total}}}})
    };
    let call = |at: &str, id: &str| {
        json!({"timestamp":at,"type":"response_item","payload":{
        "type":"function_call","name":"exec_command","arguments":r#"{"cmd":"echo ok","body":"DO_NOT_UPLOAD","password":"DO_NOT_UPLOAD"}"#,"call_id":id}})
    };
    let events = [
        json!({"timestamp":start, "type":"session_meta","payload":{"id":"rollout-session","cwd":"/work/allowed"}}),
        json!({"timestamp":start,"type":"turn_context","payload":{"model":"gpt-6.3-astra","turn_id":"private-turn"}}),
        call("2026-12-21T11:59:59Z", "old-call"),
        usage("2026-12-21T11:59:59Z", 1250),
        usage(start, 1250),
        json!({"timestamp":now,"type":"event_msg","payload":{"type":"user_message","message":"DO_NOT_UPLOAD"}}),
        call(now, "c1"),
        json!({"timestamp":now,"type":"response_item","payload":{"type":"function_call_output","call_id":"c1","output":"Process exited with code 7\nOutput:\nDO_NOT_UPLOAD"}}),
        usage(now, 2500),
        usage(now, 2500),
        json!({"timestamp":now,"type":"response_item","payload":{"type":"custom_tool_call","call_id":"c2","name":"apply_patch","input":"DO_NOT_UPLOAD"}}),
        json!({"timestamp":now,"type":"response_item","payload":{"type":"custom_tool_call_output","call_id":"c2","output":"Process exited with code 0\nOutput:\nProcess exited with code 1"}}),
        json!({"timestamp":now,"type":"turn_context","payload":{"model":"gpt-6.3-astra","turn_id":"private-turn"}}),
        {
            let mut rec = usage("2026-12-22T11:02:10Z", 3750);
            rec["timestamp"] = json!((end - chrono::Duration::minutes(1)).timestamp_micros());
            rec
        },
        call(later, "future-call"),
    ];
    let data = events
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(dir.join("rollout-good.jsonl"), &data)?;
    fs::write(
        dir.join("rollout-out.jsonl"),
        data.replace("/work/allowed", "/work/allowed-neighbor"),
    )?;
    fs::write(
        dir.join("rollout-mixed.jsonl"),
        format!(
            "{data}\n{}",
            json!({"type":"turn_context","payload":{"cwd":"/work/not-allowed"}})
        ),
    )?;
    let scope = Scope::Dir("/work/allowed".into());
    let options = ImportOptions {
        window_days: Some(1),
        ..Default::default()
    };
    let report = sync_sessions_with_options(tmp.path(), end, &scope, Agent::Codex, &options, None)?;
    assert_eq!(
        (
            report.sessions_found,
            report.tool_calls_found,
            report.usage_records_found,
            report.spans_accepted
        ),
        (1, 2, 2, 6)
    );
    let captured = server.take_otlp();
    let encoded = serde_json::to_string(&captured)?;
    for canary in [
        "DO_NOT_UPLOAD",
        "old-call",
        "future-call",
        "private-turn",
        "/work/allowed",
    ] {
        assert!(!encoded.contains(canary), "unexpected export of {canary}");
    }
    assert!(encoded.contains("echo ok"));
    let spans = captured
        .iter()
        .flat_map(|payload| {
            payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .collect::<Vec<_>>();
    let attr = |span: &Value, key: &str| {
        span["attributes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["key"] == key)
            .map(|a| a["value"].clone())
            .unwrap_or_default()
    };
    let mut groups = BTreeSet::new();
    for span in spans {
        assert_eq!(attr(span, "session.id")["stringValue"], "rollout-session");
        match span["name"].as_str() {
            Some("Model usage") => {
                assert_eq!(attr(span, "gen_ai.usage.input_tokens")["intValue"], "600");
                assert_eq!(attr(span, "gen_ai.usage.total_tokens")["intValue"], "1250");
                assert_eq!(
                    attr(span, "gen_ai.request.model")["stringValue"],
                    "gpt-6.3-astra"
                );
                let key = attr(span, "gentrail.usage.turn_id")["stringValue"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                assert_eq!(key.len(), 32);
                groups.insert(key);
            }
            Some("exec_command") => assert_eq!(span["status"]["code"], 2),
            Some("apply_patch") => assert_eq!(span["status"]["code"], 1),
            _ => {}
        }
    }
    assert_eq!(groups.len(), 1);
    // The earlier end must not mark a file containing future calls complete.
    let later = sync_sessions_with_options(
        tmp.path(),
        end + chrono::Duration::hours(1),
        &scope,
        Agent::Codex,
        &options,
        None,
    )?;
    assert_eq!(later.tool_calls_found, 3);
    Ok(())
}
