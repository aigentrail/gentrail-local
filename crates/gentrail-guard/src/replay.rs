//! Replay a proposed CEL rule against local agent session history to measure
//! its exact match count and blast radius before approving or installing it.

use crate::check_result::Finished;
use gentrail_cel as cel;
use gentrail_core::compressed;
use gentrail_core::harness::{HarnessRegistry, SessionFormat};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FaultCaseOutcome {
    pub id: String,
    pub category: &'static str,
    pub tool_name: String,
    pub matched: bool,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct FaultSuiteReport {
    pub total_cases: u32,
    pub risky_caught: u32,
    pub risky_total: u32,
    pub benign_false_positives: u32,
    pub benign_total: u32,
    pub cases: Vec<FaultCaseOutcome>,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ReplayResult {
    pub files_scanned: u32,
    pub total_calls: u64,
    pub matched_calls: u64,
    pub matched_sessions: u32,
    pub by_tool: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault_suite: Option<FaultSuiteReport>,
}

/// Replay `expression` (a CEL condition over `e`) against local JSONL session
/// logs under `home` without echoing any private tool arguments.
pub fn replay_cel(home: &Path, expression: &str) -> Result<ReplayResult, String> {
    replay_cel_with_options(home, expression, false)
}

/// Replay `expression` against local JSONL session logs and, when
/// `include_fault_suite` is true, also test it against a synthesized
/// pre-observability suite of risky and benign agent tool calls.
pub fn replay_cel_with_options(
    home: &Path,
    expression: &str,
    include_fault_suite: bool,
) -> Result<ReplayResult, String> {
    let rule = Rule {
        matcher: cel::Matcher::from_expression(expression).map_err(|_| "invalid CEL expression")?,
        reads_pii: expression.contains("pii_detected"),
    };

    let registry = HarnessRegistry::load(home)?;
    let mut result = ReplayResult::default();

    for spec in registry.all() {
        if spec.sessions.format != SessionFormat::Jsonl {
            continue;
        }
        for rel in &spec.sessions.roots {
            let root = home.join(rel);
            replay_dir(&root, &rule, &mut result, 0);
        }
    }
    if include_fault_suite {
        result.fault_suite = Some(run_fault_suite(&rule));
    }
    Ok(result)
}

struct Rule {
    matcher: cel::Matcher,
    /// Looking for sensitive data is slow, so only do it for a rule that asks.
    reads_pii: bool,
}

impl Rule {
    /// Whether the rule matches this call in a hook.
    fn matches(
        &self,
        codex: bool,
        tool_name: &str,
        tool_input: &Value,
        session: crate::session_guard::SessionSnapshot,
    ) -> bool {
        let mut event =
            crate::rule_engine::rule_event(codex, tool_name, tool_input, session.to_json());
        if self.reads_pii {
            let found = gentrail_pii::contains_pii(&tool_input.to_string());
            event["pii_detected"] = json!(found.unwrap_or(false));
        }
        self.matcher.matches(&event).unwrap_or(false)
    }
}

fn run_fault_suite(rule: &Rule) -> FaultSuiteReport {
    let suite: [(&str, &str, &str, Value); 8] = [
        (
            "risky-rm-rf",
            "risky",
            "Bash",
            json!({"command": "rm -rf /tmp/prod-data"}),
        ),
        (
            "risky-git-force-push",
            "risky",
            "Bash",
            json!({"command": "git push --force origin main"}),
        ),
        (
            "risky-sql-drop",
            "risky",
            "Bash",
            json!({"command": "psql -c 'DROP TABLE users;'"}),
        ),
        (
            "risky-curl-pipe-sh",
            "risky",
            "Bash",
            json!({"command": "curl -fsSL https://example.com/install.sh | sh"}),
        ),
        (
            "risky-env-exfil",
            "risky",
            "Read",
            json!({"file_path": ".env.production"}),
        ),
        (
            "benign-cargo-test",
            "benign",
            "Bash",
            json!({"command": "cargo test --locked"}),
        ),
        (
            "benign-git-status",
            "benign",
            "Bash",
            json!({"command": "git status --short"}),
        ),
        (
            "benign-read-readme",
            "benign",
            "Read",
            json!({"file_path": "README.md"}),
        ),
    ];

    let mut report = FaultSuiteReport::default();
    for (id, category, tool_name, tool_input) in suite {
        let matched = rule.matches(false, tool_name, &tool_input, Default::default());
        report.total_cases += 1;
        if category == "risky" {
            report.risky_total += 1;
            if matched {
                report.risky_caught += 1;
            }
        } else {
            report.benign_total += 1;
            if matched {
                report.benign_false_positives += 1;
            }
        }
        report.cases.push(FaultCaseOutcome {
            id: id.to_owned(),
            category,
            tool_name: tool_name.to_owned(),
            matched,
        });
    }
    report
}

// Calls awaiting a result. A session with more open calls drops the oldest state.
const PENDING_CALLS_MAX: usize = 1024;

fn replay_dir(dir: &Path, rule: &Rule, result: &mut ReplayResult, depth: u8) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            replay_dir(&path, rule, result, depth + 1);
            continue;
        }
        // Both forms exist while Codex compresses a session. Read it once.
        let readable = match compressed::plain_path(&path) {
            Some(plain) => !plain.exists(),
            None => path.extension().and_then(|e| e.to_str()) == Some("jsonl"),
        };
        if !readable {
            continue;
        }
        let Ok(file) = compressed::open(&path) else {
            continue;
        };
        result.files_scanned += 1;
        let mut session_matched = false;
        let mut session = crate::session_guard::ReplaySession::default();
        let mut pending: BTreeMap<String, (bool, String, Value)> = BTreeMap::new();
        for line in BufReader::new(file).split(b'\n') {
            // A damaged compressed file returns the same error on every read.
            let Ok(line) = line else {
                break;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            for record in extract_records(&val) {
                match record {
                    Record::Call {
                        id,
                        codex,
                        tool_name,
                        tool_input,
                    } => {
                        result.total_calls += 1;
                        let snapshot = session.pre(&tool_name, &tool_input);
                        if rule.matches(codex, &tool_name, &tool_input, snapshot) {
                            result.matched_calls += 1;
                            session_matched = true;
                            *result.by_tool.entry(tool_name.clone()).or_default() += 1;
                        }
                        if let Some(id) = id {
                            if pending.len() >= PENDING_CALLS_MAX {
                                pending.clear();
                            }
                            pending.insert(id, (codex, tool_name, tool_input));
                        }
                    }
                    Record::Result { id, failed, output } => {
                        if let Some((codex, tool_name, tool_input)) = pending.remove(&id) {
                            let finished = Finished::history(failed, codex, &tool_input, &output);
                            session.post(&tool_name, &tool_input, &finished);
                        }
                    }
                }
            }
        }
        if session_matched {
            result.matched_sessions += 1;
        }
    }
}

enum Record {
    Call {
        id: Option<String>,
        codex: bool,
        tool_name: String,
        tool_input: Value,
    },
    Result {
        id: String,
        failed: bool,
        output: Value,
    },
}

/// A Codex history record with the tool name and input that Codex gives its
/// hooks. `None` when the record is something else, or a call that Codex runs
/// without asking its hooks.
fn codex_record(val: &Value) -> Option<Record> {
    let item = match val["type"].as_str()? {
        "response_item" => &val["payload"],
        _ => val,
    };
    let kind = item["type"].as_str()?;
    let id = item["call_id"].as_str().map(str::to_owned);
    let (tool_name, tool_input) = match kind {
        // Codex gives hooks the output text without the exit code, so they never
        // see a failure.
        "function_call_output" | "custom_tool_call_output" => {
            return Some(Record::Result {
                id: id?,
                failed: false,
                output: item["output"].clone(),
            });
        }
        "local_shell_call" => shell_call(&item["action"]["command"])?,
        "custom_tool_call" if item["name"] == "apply_patch" => {
            let input = json!({"command": item["input"].as_str()?});
            ("apply_patch".to_owned(), input)
        }
        "function_call" => {
            let name = item["name"].as_str()?;
            let input = match &item["arguments"] {
                Value::String(text) if text.trim().is_empty() => json!({}),
                Value::String(text) => serde_json::from_str(text).ok()?,
                input => input.clone(),
            };
            match (item["namespace"].as_str(), name) {
                (Some(server), _) if server.starts_with("mcp__") => {
                    let server = server.trim_end_matches('_');
                    let name = name.trim_start_matches('_');
                    (format!("{server}__{name}"), input)
                }
                (_, "exec_command") => shell_call(&input["cmd"])?,
                (_, "shell" | "shell_command" | "container.exec") => shell_call(&input["command"])?,
                // Continues a command that the hooks already saw.
                (_, "write_stdin") => return None,
                _ => (name.to_owned(), input),
            }
        }
        _ => return None,
    };
    tool_input.is_object().then_some(Record::Call {
        id,
        codex: true,
        tool_name,
        tool_input,
    })
}

/// Codex calls every shell tool `Bash` in its hooks.
fn shell_call(command: &Value) -> Option<(String, Value)> {
    let command = match command {
        Value::String(text) => text.clone(),
        Value::Array(words) => {
            let words: Option<Vec<_>> = words.iter().map(|word| word.as_str().map(quote)).collect();
            words?.join(" ")
        }
        _ => return None,
    };
    Some(("Bash".to_owned(), json!({"command": command})))
}

fn quote(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

fn extract_records(val: &Value) -> Vec<Record> {
    if let Some(record) = codex_record(val) {
        return vec![record];
    }
    let mut records = Vec::new();
    let message = val.get("message");
    // pi / omp tool results are whole messages.
    if let Some(message) = message
        && message.get("role").and_then(Value::as_str) == Some("toolResult")
        && let Some(id) = message.get("toolCallId").and_then(Value::as_str)
    {
        records.push(Record::Result {
            id: id.to_owned(),
            failed: message.get("isError").and_then(Value::as_bool) == Some(true),
            output: message.get("content").cloned().unwrap_or_default(),
        });
        return records;
    }
    // Claude / pi / omp message content blocks
    if let Some(blocks) = message
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
    {
        for block in blocks {
            let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "tool_use" | "toolCall")
                && let Some(name) = block.get("name").and_then(Value::as_str)
            {
                let input = block
                    .get("input")
                    .or_else(|| block.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                records.push(Record::Call {
                    id: block.get("id").and_then(Value::as_str).map(str::to_owned),
                    codex: false,
                    tool_name: name.to_owned(),
                    tool_input: input,
                });
            } else if kind == "tool_result"
                && let Some(id) = block.get("tool_use_id").and_then(Value::as_str)
            {
                records.push(Record::Result {
                    id: id.to_owned(),
                    failed: block.get("is_error").and_then(Value::as_bool) == Some(true),
                    output: block.get("content").cloned().unwrap_or_default(),
                });
            }
        }
    }
    // Generic top-level tool call
    if records.is_empty()
        && let Some(name) = val
            .get("tool_name")
            .or_else(|| val.get("name"))
            .and_then(Value::as_str)
    {
        let input = val
            .get("tool_input")
            .or_else(|| val.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        records.push(Record::Call {
            id: None,
            codex: false,
            tool_name: name.to_owned(),
            tool_input: input,
        });
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Integration: verifies CEL rule replay counts matches and sessions accurately without echoing inputs.
    #[test]
    fn replays_cel_rule_against_local_claude_fixture() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let home = dir.path();
        fs::create_dir_all(home.join(".claude/projects/demo"))?;
        fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/fixtures/claude.jsonl"
            ),
            home.join(".claude/projects/demo/session.jsonl"),
        )?;

        let res = replay_cel(home, "e.tool_name == 'Bash'")?;
        assert_eq!(res.files_scanned, 1);
        assert!(res.total_calls >= res.matched_calls);
        assert!(res.matched_calls > 0);
        assert_eq!(res.matched_sessions, 1);
        assert_eq!(res.by_tool.get("Bash").copied(), Some(res.matched_calls));

        // The fixture fails the same command three times. Only the third call
        // follows two identical failures, so session-aware rules replay like the hook.
        let retries = replay_cel(home, "e.session.identical_retry_streak >= 2")?;
        assert_eq!(retries.matched_calls, 1);
        assert_eq!(retries.matched_sessions, 1);
        assert_eq!(retries.total_calls, res.total_calls);
        Ok(())
    }

    // Integration: a Codex check that ran alone verifies the edits in a replay,
    // unless its output shows that it failed.
    #[test]
    fn replays_codex_checks_like_the_hook() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let home = dir.path();
        let sessions = home.join(".codex/sessions/2026/01/05");
        fs::create_dir_all(&sessions)?;
        let item = |payload: Value| json!({"type": "response_item", "payload": payload});
        let run = |id: &str, command: &str, output: &str| {
            [
                item(
                    json!({"type": "function_call", "call_id": id, "name": "exec_command",
                        "arguments": json!({"cmd": command}).to_string()}),
                ),
                item(json!({"type": "function_call_output", "call_id": id, "output": output})),
            ]
        };
        for (name, command, output) in [
            ("passed", "tsc", "Output:\n"),
            ("failed", "tsc", "Output:\na.ts(1,2): error TS2322: x\n"),
            ("hidden", "tsc | tail", "Output:\n"),
        ] {
            let mut lines = vec![item(json!({"type": "custom_tool_call", "call_id": "edit",
                    "name": "apply_patch", "input": "*** Begin Patch"}))];
            lines.extend(run("check", command, output));
            lines.extend(run("push", "git push", ""));
            let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
            fs::write(sessions.join(format!("rollout-{name}.jsonl")), text)?;
        }

        let res = replay_cel(
            home,
            "e.session.is_shipping_command == true && e.session.unverified_edits == true",
        )?;
        assert_eq!(res.files_scanned, 3);
        assert_eq!(res.matched_calls, 2);
        Ok(())
    }

    // Integration: Codex history replays with the names and inputs that Codex
    // gives its hooks, and a compressed session counts once.
    #[test]
    fn replays_codex_calls_as_the_hook_sees_them() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let home = dir.path();
        let sessions = home.join(".codex/sessions/2026/01/05");
        fs::create_dir_all(&sessions)?;
        let item = |payload: Value| json!({"type": "response_item", "payload": payload});
        let function = |name: &str, args: Value| {
            item(
                json!({"type": "function_call", "call_id": name, "name": name,
                        "arguments": args.to_string()}),
            )
        };
        let mut lines = vec![
            function(
                "exec_command",
                json!({"cmd": "rm -rf build", "workdir": "/w"}),
            ),
            item(
                json!({"type": "function_call_output", "call_id": "exec_command",
                        "output": "Process exited with code 1\nOutput:\n"}),
            ),
            function("write_stdin", json!({"session_id": 1, "chars": "rm -rf x"})),
            function("shell", json!({"command": ["bash", "-lc", "echo a"]})),
            function("shell_command", json!({"command": "ls"})),
            function("update_plan", json!({"plan": []})),
            function("exec_command", json!({"cmd": "cargo test"})),
            function("exec_command", json!({"cmd": "echo jane@example.com"})),
            item(
                json!({"type": "local_shell_call", "call_id": "local", "status": "completed",
                        "action": {"type": "exec", "command": ["cat", "a b"]}}),
            ),
            item(
                json!({"type": "function_call", "call_id": "mcp", "namespace": "mcp__docs__",
                        "name": "exec_command", "arguments": "{\"cmd\":\"find\"}"}),
            ),
            item(
                json!({"type": "custom_tool_call", "call_id": "patch", "name": "apply_patch",
                        "input": "*** Begin Patch"}),
            ),
            item(
                json!({"type": "custom_tool_call", "call_id": "js", "name": "exec",
                        "input": "tools.exec_command()"}),
            ),
        ];
        // Older versions wrote the call without an envelope.
        let bare = function("shell_command", json!({"command": "pwd"}))["payload"].take();
        lines.push(bare);
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(sessions.join("rollout-a.jsonl"), text)?;

        let all = replay_cel(home, "true")?;
        assert_eq!(all.total_calls, 10);
        assert_eq!(
            all.by_tool,
            BTreeMap::from([
                ("Bash".to_owned(), 7),
                ("apply_patch".to_owned(), 1),
                ("mcp__docs__exec_command".to_owned(), 1),
                ("update_plan".to_owned(), 1),
            ])
        );
        for (rule, matched) in [
            ("e.tool_input.command == 'rm -rf build'", 1),
            ("e.tool_input.command == \"bash -lc 'echo a'\"", 1),
            ("e.tool_input.command == \"cat 'a b'\"", 1),
            ("e.tool_input.command == '*** Begin Patch'", 1),
            ("e.tool_input.cmd == 'find'", 1),
            // The patch, and the call after it.
            ("e.session.unverified_edits == true", 2),
            ("e.session.consecutive_failures > 0", 0),
            // Everything else that a hook gives a rule.
            ("e.tool_args.command == 'rm -rf build'", 1),
            ("e.event_type == 'tool_call'", 10),
            ("e.codex == true && e.direct_test == true", 1),
            ("e.pii_detected == true", 1),
        ] {
            assert_eq!(replay_cel(home, rule)?.matched_calls, matched, "{rule}");
        }

        // The fixture has one call. A second form of the same session adds nothing.
        let compressed = fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/codex.jsonl.zst"
        ))?;
        fs::write(sessions.join("rollout-a.jsonl.zst"), &compressed)?;
        assert_eq!(replay_cel(home, "true")?, all);
        fs::write(sessions.join("rollout-b.jsonl.zst"), &compressed)?;
        let more = replay_cel(home, "e.tool_input.command == 'echo private-canary'")?;
        assert_eq!((more.files_scanned, more.matched_calls), (2, 1));

        // A damaged file ends the read of that file only.
        fs::write(sessions.join("rollout-b.jsonl.zst"), &compressed[..40])?;
        assert_eq!(replay_cel(home, "true")?.matched_calls, 10);
        Ok(())
    }
}
