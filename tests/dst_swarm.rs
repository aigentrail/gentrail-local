//! Antithesis-style Deterministic Simulation Testing (DST) swarm over the real
//! `gentrail` binary and SaaS client: randomizes filesystem chaos (corrupt
//! JSONL, bad SQLite DBs, read-only dirs, symlinks, stale /tmp hooks, custom
//! harnesses.json, planted canary secrets) AND SaaS network faults (400, 401,
//! 429, 500, truncated JSON), emits structured pre-observability JSONL
//! telemetry (`GENTRAIL_DST_TELEMETRY_PATH`), and verifies `always` (safety) +
//! `sometimes` (liveness) invariants across seeds.

use gentrail_local::dst::{Rng, SimTracker, swarm_config};
use gentrail_local::fix::Agent;
use gentrail_local::saas::{Connection, DecideRequest, WhenUnreachable, decide, sync_sessions};
use gentrail_local::scope::Scope;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HARNESSES: [&str; 5] = ["claude", "codex", "pi", "omp", "agy"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaasFaultMode {
    Ok,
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
}

impl FaultSaasServer {
    fn start() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = format!("http://{}", listener.local_addr()?);
        let mode = Arc::new(Mutex::new(SaasFaultMode::Ok));
        let received_otlp = Arc::new(Mutex::new(Vec::new()));
        let mode_clone = Arc::clone(&mode);
        let otlp_clone = Arc::clone(&received_otlp);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(cloned);
                let mut content_length = 0usize;
                let mut first = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if first.is_empty() {
                        first = line.clone();
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut body_bytes = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body_bytes);
                }
                let path = first.split_whitespace().nth(1).unwrap_or_default();
                let current_mode = *mode_clone.lock().unwrap_or_else(|e| e.into_inner());

                let (status, resp_body) = match current_mode {
                    SaasFaultMode::Ok => {
                        if path == "/v1/traces" {
                            if let Ok(parsed) = serde_json::from_slice::<Value>(&body_bytes) {
                                otlp_clone
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(parsed);
                            }
                            ("200 OK", r#"{"partialSuccess":{}}"#)
                        } else if path == "/api/v1/decide" {
                            ("200 OK", r#"{"decision":"ALLOW"}"#)
                        } else {
                            ("200 OK", r#"{"ok":true}"#)
                        }
                    }
                    SaasFaultMode::Http400 => ("400 Bad Request", r#"{"error":"bad request"}"#),
                    SaasFaultMode::Http401 => ("401 Unauthorized", r#"{"error":"unauthorized"}"#),
                    SaasFaultMode::Http429 => {
                        ("429 Too Many Requests", r#"{"error":"rate limited"}"#)
                    }
                    SaasFaultMode::Http500 => ("500 Internal Server Error", r#"{"error":"boom"}"#),
                    SaasFaultMode::TruncatedJson => ("200 OK", r#"{"decision":"ALLOW"#),
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });

        Ok(Self {
            addr,
            mode,
            received_otlp,
        })
    }

    fn set_mode(&self, next: SaasFaultMode) {
        *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = next;
    }

    fn take_otlp(&self) -> Vec<Value> {
        std::mem::take(&mut *self.received_otlp.lock().unwrap_or_else(|e| e.into_inner()))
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
            SaasFaultMode::Ok | SaasFaultMode::Http401 => {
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
            SaasFaultMode::Ok => {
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
