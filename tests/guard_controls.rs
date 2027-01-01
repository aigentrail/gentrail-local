//! The workspace's controls, run through the real hook against a server on this
//! computer.
mod support;

use serde_json::{Value, json};
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

#[derive(Default)]
struct Served {
    /// The settings, or `None` for a server that doesn't know the path.
    settings: Option<Value>,
    down: bool,
    settings_reads: usize,
    decisions: usize,
    activity: Vec<Value>,
    tasks: Vec<Value>,
}

struct Server {
    origin: String,
    served: Arc<Mutex<Served>>,
}

impl Server {
    fn start(settings: Value) -> Result<Self, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let origin = format!("http://{}", listener.local_addr()?);
        let served = Arc::new(Mutex::new(Served {
            settings: Some(settings),
            ..Served::default()
        }));
        let state = served.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = state.clone();
                std::thread::spawn(move || answer(stream, &state));
            }
        });
        Ok(Self { origin, served })
    }

    fn served(&self) -> std::sync::MutexGuard<'_, Served> {
        self.served.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn controls(&self) -> Vec<Value> {
        self.served()
            .activity
            .iter()
            .filter(|span| attribute(span, "input.value").contains("gentrail_control"))
            .cloned()
            .collect()
    }
}

fn attribute(span: &Value, key: &str) -> String {
    span["attributes"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|attribute| attribute["key"] == key)
        .and_then(|attribute| attribute["value"]["stringValue"].as_str())
        .unwrap_or_default()
        .to_owned()
}

fn answer(mut stream: std::net::TcpStream, served: &Mutex<Served>) -> Option<()> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut first = String::new();
    reader.read_line(&mut first).ok()?;
    let mut length = 0;
    let mut authorized = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        if line.trim().is_empty() {
            break;
        }
        let line = line.to_ascii_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().ok()?;
        }
        authorized |= line.starts_with("authorization: bearer synthetic-key");
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let path = first.split_whitespace().nth(1)?;
    let (status, reply) = {
        let mut served = served.lock().unwrap_or_else(|e| e.into_inner());
        if served.down {
            (503, json!({}))
        } else if !authorized {
            (401, json!({}))
        } else if path == "/api/v1/access" {
            (200, json!({"ok": true}))
        } else if path == "/api/v1/guard/controls" {
            served.settings_reads += 1;
            match &served.settings {
                Some(settings) => (200, settings.clone()),
                None => (404, json!({})),
            }
        } else if path == "/api/v1/guard/task-usage" {
            served.tasks.push(body);
            (200, json!({"cost_usd": 1.0}))
        } else if path == "/api/v1/decide" {
            served.decisions += 1;
            (200, json!({"decision": "ALLOW"}))
        } else if path == "/v1/traces" {
            for resource in body["resourceSpans"].as_array().into_iter().flatten() {
                let spans = resource["scopeSpans"][0]["spans"].as_array();
                served.activity.extend(spans.into_iter().flatten().cloned());
            }
            (200, json!({}))
        } else {
            (404, json!({}))
        }
    };
    let reply = reply.to_string();
    write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    )
    .ok()
}

fn repeat(mode: &str) -> Value {
    json!({"controls": {"revision": "1", "repeat": {"mode": mode, "max": 3}, "failing": {"mode": "off"}},
        "task_alert": {"mode": "off", "threshold_usd": 25}})
}

fn failing(mode: &str) -> Value {
    json!({"controls": {"revision": "1", "repeat": {"mode": "off"},
        "failing": {"mode": mode, "min_calls": 5, "rate": 0.8, "pause_seconds": 1800}},
        "task_alert": {"mode": "off"}})
}

fn alert(mode: &str) -> Value {
    json!({"controls": {"repeat": {"mode": "off"}, "failing": {"mode": "off"}},
        "task_alert": {"mode": mode, "threshold_usd": 25}})
}

struct Home {
    _temp: TempDir,
    path: PathBuf,
    server: Server,
}

impl Home {
    fn new(settings: Value) -> Result<Self, Box<dyn Error>> {
        let temp = TempDir::new()?;
        let path = temp.path().canonicalize()?;
        let home = Self {
            _temp: temp,
            path,
            server: Server::start(settings)?,
        };
        for agent in ["claude", "codex", "pi", "agy"] {
            home.connect(agent, "synthetic-key")?;
        }
        Ok(home)
    }

    fn connect(&self, agent: &str, key: &str) -> TestResult {
        let folder = self.path.join(".gentrail/connections");
        fs::create_dir_all(&folder)?;
        // Gentrail keeps its folder private.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let private = fs::Permissions::from_mode(0o700);
            fs::set_permissions(self.path.join(".gentrail"), private)?;
        }
        let connection = json!({"client": agent, "agent_id": format!("gentrail-{agent}"),
            "endpoint": format!("{}/api/v1/decide", self.server.origin), "api_key": key,
            "when_unreachable": "allow"});
        fs::write(folder.join(format!("{agent}.json")), connection.to_string())?;
        Ok(())
    }

    fn command(&self) -> Command {
        let mut command = Command::new(support::gentrail_bin());
        command
            .env_clear()
            .env("HOME", &self.path)
            .env("PATH", "")
            .env("GENTRAIL_CREDSTORE", "file")
            .current_dir(&self.path);
        command
    }

    fn spawn(
        &self,
        agent: &str,
        mode: &str,
        event: &Value,
    ) -> Result<std::process::Child, Box<dyn Error>> {
        let mut command = self.command();
        command.args(["hook", "--mode", mode, "--agent", agent]);
        if agent == "agy" {
            command.arg("--agy");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or("stdin")?
            .write_all(event.to_string().as_bytes())?;
        Ok(child)
    }

    fn hook(&self, agent: &str, event: &Value) -> Result<Output, Box<dyn Error>> {
        Ok(self.spawn(agent, "enforce", event)?.wait_with_output()?)
    }

    /// Whether the call was stopped, and what the agent was told.
    fn call(
        &self,
        agent: &str,
        session: &str,
        tool: &str,
        args: &str,
    ) -> Result<Option<String>, Box<dyn Error>> {
        stopped(&self.hook(agent, &call(session, tool, args))?)
    }

    fn result(&self, agent: &str, event: &str, tool: &str) -> TestResult {
        let event = json!({"hook_event_name": event, "session_id": "s", "tool_name": tool,
            "tool_input": {}, "tool_response": {}});
        let output = self.hook(agent, &event)?;
        assert!(
            output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
        Ok(())
    }

    fn files(&self, prefix: &str) -> Vec<PathBuf> {
        fs::read_dir(self.path.join(".gentrail/guard-controls"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(prefix) && name.ends_with(".json"))
            })
            .collect()
    }

    /// Makes the saved settings as old as `seconds`.
    fn age_settings(&self, seconds: u64) -> TestResult {
        for path in self.files("settings-") {
            let mut cache: Value = serde_json::from_slice(&fs::read(&path)?)?;
            for field in ["fetched_at", "tried_at"] {
                let at = cache[field].as_u64().unwrap_or_default();
                cache[field] = json!(at.saturating_sub(seconds));
            }
            fs::write(path, cache.to_string())?;
        }
        Ok(())
    }
}

fn call(session: &str, tool: &str, args: &str) -> Value {
    json!({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": tool,
        "tool_input": {"command": args}})
}

fn stopped(output: &Output) -> Result<Option<String>, Box<dyn Error>> {
    let person = String::from_utf8(output.stderr.clone())?;
    match output.status.code() {
        Some(2) => Ok(Some(person)),
        Some(0) => Ok(None),
        _ => Err(format!("{output:?}").into()),
    }
}

const FOURTH: &str = "gentrail: blocked: Gentrail stopped this call: it is the same Bash call with the same arguments 4 times in a row. Try a different approach or ask the user.\n";

#[test]
fn the_fourth_identical_call_is_stopped() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    for agent in ["claude", "codex", "pi"] {
        let session = format!("session-{agent}");
        for _ in 0..3 {
            assert_eq!(
                home.call(agent, &session, "Bash", "synthetic-secret")?,
                None
            );
        }
        let told = home.call(agent, &session, "Bash", "synthetic-secret")?;
        assert_eq!(told.as_deref(), Some(FOURTH), "{agent}");
        assert_eq!(home.call(agent, &session, "Bash", "another")?, None);
        assert_eq!(
            home.call(agent, "other session", "Bash", "synthetic-secret")?,
            None
        );
    }
    // A stopped call isn't sent for a decision.
    assert_eq!(home.server.served().decisions, 15);
    let reported = home.server.controls();
    assert_eq!(reported.len(), 3, "{reported:?}");
    let input: Value = serde_json::from_str(&attribute(&reported[0], "input.value"))?;
    assert_eq!(
        input,
        json!({"gentrail_control": "repeat-cap", "mode": "enforce", "tool": "Bash"})
    );
    assert_eq!(reported[0]["name"], "Repeated identical calls");
    assert_eq!(
        attribute(&reported[0], "aigentrail.evidence.kind"),
        "policy_check"
    );
    assert_eq!(attribute(&reported[0], "session.id"), "session-claude");
    assert!(attribute(&reported[0], "output.value").starts_with("Stopped: "));
    for path in home.files("state-") {
        assert!(!fs::read_to_string(path)?.contains("synthetic-secret"));
    }
    Ok(())
}

#[test]
fn antigravity_is_told_to_deny_the_fourth_identical_call() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    let event = json!({"hookEventName": "PreToolUse", "conversationId": "c",
        "toolCall": {"name": "run_command", "args": {"command": "ls"}}});
    let mut answers = Vec::new();
    for _ in 0..4 {
        let output = home.hook("agy", &event)?;
        answers.push(serde_json::from_slice::<Value>(&output.stdout)?);
    }
    assert_eq!(answers[2], json!({}));
    assert_eq!(answers[3]["decision"], "deny");
    assert!(
        answers[3]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("4 times in a row"))
    );
    Ok(())
}

#[test]
fn watch_mode_reports_and_never_stops() -> TestResult {
    let home = Home::new(repeat("watch"))?;
    for _ in 0..5 {
        let output = home.hook("claude", &call("s", "Bash", "ls"))?;
        assert!(
            output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
            "{output:?}"
        );
    }
    let reported = home.server.controls();
    assert_eq!(reported.len(), 2);
    assert!(
        attribute(&reported[0], "output.value").starts_with("Watch only, the call went ahead.")
    );
    assert_eq!(home.server.served().decisions, 5);
    Ok(())
}

#[test]
fn controls_that_are_off_keep_no_state_and_read_the_settings_once() -> TestResult {
    let home = Home::new(repeat("off"))?;
    for _ in 0..6 {
        assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
        home.result("claude", "PostToolUseFailure", "Bash")?;
    }
    assert_eq!(home.server.served().settings_reads, 1);
    assert!(home.files("state-").is_empty());
    assert!(home.server.controls().is_empty());
    Ok(())
}

#[test]
fn an_observe_hook_is_never_stopped() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    for _ in 0..6 {
        let output = home
            .spawn("claude", "observe", &call("s", "Bash", "ls"))?
            .wait_with_output()?;
        assert!(
            output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
    }
    assert_eq!(home.server.served().settings_reads, 0);
    Ok(())
}

#[test]
fn a_server_that_is_down_never_stops_a_call_without_saved_settings() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    home.server.served().down = true;
    for _ in 0..6 {
        assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    }
    assert!(home.files("state-").is_empty());
    Ok(())
}

#[test]
fn saved_settings_apply_for_a_day_while_the_server_is_down() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    for _ in 0..3 {
        assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    }
    home.server.served().down = true;
    home.age_settings(600)?;
    assert!(
        home.call("claude", "s", "Bash", "ls")?
            .is_some_and(|told| told.contains("4 times"))
    );
    home.age_settings(25 * 60 * 60)?;
    assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    Ok(())
}

#[test]
fn an_older_server_is_quiet_and_asked_once_a_minute() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    home.server.served().settings = None;
    for _ in 0..5 {
        let output = home.hook("claude", &call("s", "Bash", "ls"))?;
        assert!(
            output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
            "{output:?}"
        );
    }
    assert_eq!(home.server.served().settings_reads, 1);
    home.age_settings(61)?;
    assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    assert_eq!(home.server.served().settings_reads, 2);
    Ok(())
}

#[test]
fn hooks_that_run_at_once_are_all_counted() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    assert_eq!(home.call("claude", "warm", "Read", "x")?, None);
    let children = (0..3)
        .map(|_| home.spawn("claude", "enforce", &call("s", "Bash", "ls")))
        .collect::<Result<Vec<_>, _>>()?;
    for child in children {
        assert_eq!(stopped(&child.wait_with_output()?)?, None);
    }
    assert!(home.call("claude", "s", "Bash", "ls")?.is_some());
    Ok(())
}

#[test]
fn another_workspace_starts_with_no_count() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    for _ in 0..3 {
        assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    }
    let first = home.files("state-");
    // The same server, but another key, so it is another connection.
    home.connect("claude", "synthetic-key-2")?;
    assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    home.connect("claude", "synthetic-key")?;
    assert!(home.call("claude", "s", "Bash", "ls")?.is_some());
    assert_eq!(first.len(), 1);
    Ok(())
}

#[test]
fn state_that_is_held_damaged_or_unwritable_stops_nothing() -> TestResult {
    let home = Home::new(repeat("enforce"))?;
    for _ in 0..3 {
        assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    }
    let state = home.files("state-").pop().ok_or("state")?;
    let held = fs::OpenOptions::new()
        .write(true)
        .open(state.with_extension("lock"))?;
    held.lock()?;
    assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    drop(held);
    assert!(home.call("claude", "s", "Bash", "ls")?.is_some());

    fs::write(&state, "{not json")?;
    assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);

    let folder = home.path.join(".gentrail/guard-controls");
    fs::remove_dir_all(&folder)?;
    fs::write(&folder, "a file, not a folder")?;
    for _ in 0..6 {
        assert_eq!(home.call("claude", "s", "Bash", "ls")?, None);
    }
    Ok(())
}

#[test]
fn a_tool_that_keeps_failing_is_paused_until_it_is_resumed() -> TestResult {
    for agent in ["claude", "pi"] {
        let home = Home::new(failing("enforce"))?;
        for _ in 0..5 {
            assert_eq!(home.call(agent, "s", "search", "a")?, None);
            home.result(agent, "PostToolUseFailure", "search")?;
        }
        let told = home.call(agent, "s", "search", "b")?.ok_or("not paused")?;
        assert!(
            told.contains("Gentrail paused search because most of its recent calls failed."),
            "{told}"
        );
        assert_eq!(home.call(agent, "s", "other", "b")?, None);

        let mut settings = failing("enforce");
        settings["controls"]["failing"]["resumed"] = json!({"search": "2200-01-01T00:00:00Z"});
        home.server.served().settings = Some(settings);
        home.age_settings(61)?;
        assert_eq!(home.call(agent, "s", "search", "b")?, None);
    }
    Ok(())
}

#[test]
fn a_success_counts_against_the_failure_rate() -> TestResult {
    let home = Home::new(failing("enforce"))?;
    for event in [
        "PostToolUseFailure",
        "PostToolUse",
        "PostToolUseFailure",
        "PostToolUse",
        "PostToolUseFailure",
        "PostToolUseFailure",
    ] {
        home.result("claude", event, "search")?;
    }
    assert_eq!(home.call("claude", "s", "search", "a")?, None);
    Ok(())
}

#[test]
fn agents_that_do_not_mark_failures_are_not_counted() -> TestResult {
    let home = Home::new(failing("enforce"))?;
    for _ in 0..6 {
        home.result("codex", "PostToolUse", "shell")?;
    }
    assert_eq!(home.call("codex", "s", "shell", "a")?, None);
    assert!(
        home.files("state-").iter().all(|path| {
            fs::read_to_string(path).is_ok_and(|state| !state.contains("outcomes"))
        })
    );
    Ok(())
}

fn claude_message(id: &str, output: u64) -> String {
    json!({"type": "assistant", "timestamp": "2026-12-04T10:00:00Z", "message": {"id": id,
        "model": "claude-opus-5-5", "content": [],
        "usage": {"input_tokens": 1, "output_tokens": output, "cache_read_input_tokens": 2,
            "cache_creation_input_tokens": 3,
            "cache_creation": {"ephemeral_5m_input_tokens": 1, "ephemeral_1h_input_tokens": 2}}}})
    .to_string()
        + "\n"
}

fn claude_prompt() -> String {
    r#"{"type":"user","message":{"content":"synthetic prompt"}}"#.to_owned() + "\n"
}

fn append(path: &Path, text: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(text.as_bytes())?;
    Ok(())
}

fn end_task(home: &Home, agent: &str, transcript: &Path) -> TestResult {
    let event = json!({"hook_event_name": "Stop", "session_id": "session-1",
        "transcript_path": transcript, "stop_hook_active": false});
    let output = home.hook(agent, &event)?;
    assert!(
        output.status.success() && output.stdout.is_empty(),
        "{output:?}"
    );
    Ok(())
}

fn usage(calls: u64, output: u64) -> Value {
    json!([{"Model": "claude-opus-5-5", "Calls": calls, "Input": calls, "Output": output,
        "CacheRead": 2 * calls, "CacheWrite5m": calls, "CacheWrite1h": 2 * calls}])
}

#[test]
fn the_end_of_a_task_sends_its_usage_once() -> TestResult {
    let home = Home::new(alert("enforce"))?;
    let transcript = home.path.join("projects/p/session-1.jsonl");
    // The session ran before: only its last turn is this task.
    let earlier = [claude_prompt(), claude_message("m1", 1000), claude_prompt()].concat();
    let tool_result =
        r#"{"type":"user","message":{"content":[{"type":"tool_result"}]}}"#.to_owned() + "\n";
    let this = [
        claude_message("m2", 7),
        claude_message("m2", 7),
        tool_result,
        claude_message("m3", 5),
    ]
    .concat();
    append(&transcript, &(earlier + &this))?;
    end_task(&home, "claude", &transcript)?;
    {
        let served = home.server.served();
        assert_eq!(served.tasks.len(), 1);
        assert_eq!(served.tasks[0]["usage"], usage(2, 12));
        let key = served.tasks[0]["session_key"].as_str().ok_or("key")?;
        assert_eq!(key.len(), 24);
        assert!(
            served.tasks[0]["ended_at"]
                .as_u64()
                .is_some_and(|at| at > 0)
        );
        assert!(!served.tasks[0].to_string().contains("synthetic prompt"));
    }
    // Nothing new, so nothing is sent.
    end_task(&home, "claude", &transcript)?;
    assert_eq!(home.server.served().tasks.len(), 1);

    // The next task, with a subagent. A repeated message isn't counted again.
    append(
        &transcript,
        &[
            claude_prompt(),
            claude_message("m3", 5),
            claude_message("m4", 20),
        ]
        .concat(),
    )?;
    append(
        &transcript
            .with_extension("")
            .join("subagents/agent-a.jsonl"),
        &claude_message("sub", 30),
    )?;
    end_task(&home, "claude", &transcript)?;
    assert_eq!(home.server.served().tasks[1]["usage"], usage(2, 50));
    Ok(())
}

#[test]
fn a_codex_task_is_read_from_its_session_file() -> TestResult {
    let home = Home::new(alert("watch"))?;
    let rollout = home
        .path
        .join(".codex/sessions/2026/12/04/rollout-x-session-1.jsonl");
    let count = |total: u64| {
        json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"total_tokens": total},
            "last_token_usage": {"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 9}}}})
        .to_string()
            + "\n"
    };
    let prompt =
        json!({"type": "event_msg", "payload": {"type": "user_message"}}).to_string() + "\n";
    let model = json!({"type": "turn_context", "payload": {"model": "gpt-6"}}).to_string() + "\n";
    append(
        &rollout,
        &[
            prompt.clone(),
            model,
            count(10),
            prompt,
            count(20),
            count(20),
        ]
        .concat(),
    )?;
    // Codex may name no file.
    let event =
        json!({"hook_event_name": "Stop", "session_id": "session-1", "transcript_path": null});
    assert!(home.hook("codex", &event)?.status.success());
    let served = home.server.served();
    assert_eq!(
        served.tasks[0]["usage"],
        json!([{"Model": "gpt-6", "Calls": 1, "Input": 60, "Output": 9, "CacheRead": 40, "CacheWrite5m": 0, "CacheWrite1h": 0}])
    );
    Ok(())
}

// Regression: the cost warning read only the events, so a response without one, such as
// a compaction, cost nothing. A response with both lines counts once.
#[test]
fn a_codex_task_counts_a_response_once_from_its_record_or_its_event() -> TestResult {
    let home = Home::new(alert("watch"))?;
    let rollout = home
        .path
        .join(".codex/sessions/2026/12/04/rollout-x-session-1.jsonl");
    let line =
        |kind: &str, payload: Value| json!({"type": kind, "payload": payload}).to_string() + "\n";
    let usage = json!({"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 9, "total_tokens": 109});
    let record = |id: &str| {
        line(
            "token_usage_record",
            json!({"turn_id": "t", "response_id": id, "model": "gpt-6", "usage": usage}),
        )
    };
    let event = |total: u64| {
        line(
            "event_msg",
            json!({"type": "token_count", "info": {
                "total_token_usage": {"total_tokens": total}, "last_token_usage": usage}}),
        )
    };
    let prompt = || line("event_msg", json!({"type": "user_message"}));
    let model = line("turn_context", json!({"model": "gpt-6", "turn_id": "t"}));
    let stop =
        json!({"hook_event_name": "Stop", "session_id": "session-1", "transcript_path": null});
    // Two responses, a compaction, and a record whose event comes later.
    let first = [
        prompt(),
        model,
        record("r1"),
        event(109),
        record("r2"),
        record("r3"),
        event(218),
        record("r4"),
    ];
    append(&rollout, &first.concat())?;
    assert!(home.hook("codex", &stop)?.status.success());
    append(
        &rollout,
        &[event(327), prompt(), record("r5"), event(436)].concat(),
    )?;
    assert!(home.hook("codex", &stop)?.status.success());
    let served = home.server.served();
    let calls: Vec<_> = served
        .tasks
        .iter()
        .map(|task| task["usage"][0]["Calls"].clone())
        .collect();
    assert_eq!(calls, [json!(4), json!(1)]);
    Ok(())
}

// Regression: with paginated history, a prompt is an item, so the first report of a
// session had the use of all its tasks as one.
#[test]
fn a_codex_prompt_in_an_item_starts_a_task() -> TestResult {
    let event =
        |payload: Value| json!({"type": "event_msg", "payload": payload}).to_string() + "\n";
    let item = |kind: &str| {
        event(
            json!({"type": "item_completed", "turn_id": "t", "item": {"type": kind,
            "content": [{"type": "text", "text": "\"user_message\" \"UserMessage\""}]}}),
        )
    };
    let said = || event(json!({"type": "user_message", "message": "Go on"}));
    let count = |total: u64| {
        event(json!({"type": "token_count", "info": {
            "total_token_usage": {"total_tokens": total},
            "last_token_usage": {"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 9}}}))
    };
    for (name, prompt) in [
        ("an item", item("UserMessage")),
        ("both forms", said() + &item("UserMessage")),
        ("an event", said()),
    ] {
        let home = Home::new(alert("watch"))?;
        let rollout = home
            .path
            .join(".codex/sessions/2026/12/04/rollout-x-session-1.jsonl");
        // Only a prompt of a person starts a task, not the answer or a hook.
        let lines = [
            prompt.clone(),
            count(10),
            prompt,
            count(20),
            item("AgentMessage"),
            count(30),
            item("HookPrompt"),
            count(40),
        ];
        append(&rollout, &lines.concat())?;
        let stop =
            json!({"hook_event_name": "Stop", "session_id": "session-1", "transcript_path": null});
        assert!(home.hook("codex", &stop)?.status.success());
        let served = home.server.served();
        assert_eq!(served.tasks[0]["usage"][0]["Calls"], 3, "{name}");
    }
    Ok(())
}

// Regression: a cursor of 0.8.16 keeps its total, so a repeated event stays uncounted.
#[test]
fn a_cursor_of_an_earlier_release_goes_on_for_codex() -> TestResult {
    let home = Home::new(alert("watch"))?;
    let rollout = home
        .path
        .join(".codex/sessions/2026/12/04/rollout-x-session-1.jsonl");
    let count = |total: u64| {
        json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"total_tokens": total},
            "last_token_usage": {"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 9}}}})
        .to_string()
            + "\n"
    };
    let prompt =
        json!({"type": "event_msg", "payload": {"type": "user_message"}}).to_string() + "\n";
    let stop =
        json!({"hook_event_name": "Stop", "session_id": "session-1", "transcript_path": null});
    append(&rollout, &[prompt.clone(), count(10)].concat())?;
    assert!(home.hook("codex", &stop)?.status.success());
    let cursors: Vec<_> = fs::read_dir(home.path.join(".gentrail/guard-controls/tasks"))?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| fs::read_to_string(path).is_ok_and(|text| text.contains("\"offset\"")))
        .collect();
    assert_eq!(cursors.len(), 1, "{cursors:?}");
    let mut cursor: Value = serde_json::from_slice(&fs::read(&cursors[0])?)?;
    let fields = cursor.as_object_mut().ok_or("no cursor")?;
    fields.remove("codex");
    fields.insert("codex_total".into(), json!(10));
    fields.insert("codex_model".into(), json!("gpt-6"));
    fs::write(&cursors[0], cursor.to_string())?;
    append(&rollout, &[prompt, count(10), count(20)].concat())?;
    assert!(home.hook("codex", &stop)?.status.success());
    let served = home.server.served();
    let last = &served.tasks.last().ok_or("no task")?["usage"][0];
    assert_eq!(
        (&last["Model"], &last["Calls"]),
        (&json!("gpt-6"), &json!(1))
    );
    Ok(())
}

#[test]
fn a_task_is_not_read_without_the_alert_or_a_server() -> TestResult {
    let home = Home::new(alert("off"))?;
    let transcript = home.path.join("session-1.jsonl");
    append(
        &transcript,
        &[claude_prompt(), claude_message("m1", 10)].concat(),
    )?;
    end_task(&home, "claude", &transcript)?;
    assert!(home.server.served().tasks.is_empty());
    assert!(!home.path.join(".gentrail/guard-controls/tasks").exists());
    home.server.served().settings = Some(alert("enforce"));
    home.server.served().down = true;
    home.age_settings(25 * 60 * 60)?;
    end_task(&home, "claude", &transcript)?;
    end_task(&home, "claude", &home.path.join("missing.jsonl"))?;
    assert!(home.server.served().tasks.is_empty());
    // A Stop event to a hook without a connection does nothing.
    let mut plain = home
        .command()
        .args(["hook", "--mode", "enforce"])
        .stdin(Stdio::null())
        .spawn()?;
    assert!(plain.wait()?.success());
    Ok(())
}

#[test]
fn only_a_connected_hook_is_told_when_a_task_ends() -> TestResult {
    let home = Home::new(repeat("off"))?;
    for (agent, file) in [
        ("claude", ".claude/settings.json"),
        ("codex", ".codex/hooks.json"),
    ] {
        let run = |arguments: &[&str]| -> Result<Output, Box<dyn Error>> {
            let output = home
                .command()
                .args(arguments)
                .arg("--home")
                .arg(&home.path)
                .output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(output)
        };
        let settings = home.path.join(file);
        let installed = || -> Result<Value, Box<dyn Error>> {
            Ok(serde_json::from_slice(&fs::read(&settings)?)?)
        };
        let status = || -> Result<Value, Box<dyn Error>> {
            Ok(serde_json::from_slice(
                &run(&["hooks", "status", "--agent", agent])?.stdout,
            )?)
        };
        run(&["hooks", "install", "--agent", agent])?;
        assert!(installed()?["hooks"].get("Stop").is_none());
        run(&["hooks", "uninstall", "--agent", agent])?;

        let connect = [
            "setup",
            "--agent",
            agent,
            "--mode",
            "enforce",
            "--import",
            "no",
            "--url",
            &home.server.origin,
        ];
        let output = home
            .command()
            .args(connect)
            .arg("--home")
            .arg(&home.path)
            .env("GENTRAIL_API_KEY", "synthetic-key")
            .output()?;
        if !installed().is_ok_and(|settings| settings["hooks"].get("Stop").is_some()) {
            return Err(format!("{output:?}").into());
        }
        assert_eq!(status()?[0]["state"], "configured");
        assert_eq!(status()?[0].get("outdated"), None);

        // Only Codex needs the end of a session, and allows it 3 seconds.
        let end = installed()?["hooks"].get("SessionEnd").cloned();
        assert_eq!(end.is_some(), agent == "codex" && cfg!(unix));
        if let Some(end) = end {
            assert_eq!(end[0]["hooks"][0]["timeout"], 3);
            let mut earlier = installed()?;
            earlier["hooks"]
                .as_object_mut()
                .ok_or("hooks")?
                .remove("SessionEnd");
            fs::write(&settings, earlier.to_string())?;
            assert_eq!(status()?[0]["state"], "configured");
            assert_eq!(status()?[0]["outdated"], true);
            run(&["hooks", "install", "--agent", agent])?;
            assert!(installed()?["hooks"].get("SessionEnd").is_some());
        }

        // An earlier release installed no Stop hook.
        let mut earlier = installed()?;
        earlier["hooks"]
            .as_object_mut()
            .ok_or("hooks")?
            .remove("Stop");
        fs::write(&settings, earlier.to_string())?;
        assert_eq!(status()?[0]["state"], "configured");
        assert_eq!(status()?[0]["outdated"], true);
        run(&["hooks", "install", "--agent", agent])?;
        assert!(installed()?["hooks"].get("Stop").is_some());
        run(&["hooks", "uninstall", "--agent", agent])?;
        assert!(installed()?.get("hooks").is_none());
    }
    Ok(())
}

/// Contract: Codex trusts a hook by its position. So installing again leaves
/// every hook of the person where it is, in the same group and in later ones.
#[test]
fn installing_again_moves_no_hook_of_the_person() -> TestResult {
    let home = Home::new(repeat("off"))?;
    for (agent, file) in [
        ("claude", ".claude/settings.json"),
        ("codex", ".codex/hooks.json"),
    ] {
        let settings = home.path.join(file);
        let install = |mode: &str| -> Result<Value, Box<dyn Error>> {
            let output = home
                .command()
                .args(["hooks", "install", "--agent", agent, "--mode", mode])
                .arg("--home")
                .arg(&home.path)
                .output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(serde_json::from_slice(&fs::read(&settings)?)?)
        };
        let mut shared = install("enforce")?;
        let own = json!({"type": "command", "command": "true"});
        let groups = shared["hooks"]["PreToolUse"]
            .as_array_mut()
            .ok_or("groups")?;
        groups[0]["hooks"]
            .as_array_mut()
            .ok_or("handlers")?
            .push(own.clone());
        groups.push(json!({"matcher": "*", "hooks": [own]}));
        fs::write(&settings, shared.to_string())?;
        assert_eq!(install("enforce")?, shared);

        let mut observed = install("observe")?;
        let ours = &mut observed["hooks"]["PreToolUse"][0]["hooks"][0];
        let before = &shared["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_ne!(ours, before);
        *ours = before.clone();
        assert_eq!(
            observed["hooks"]["PreToolUse"],
            shared["hooks"]["PreToolUse"]
        );
    }
    Ok(())
}

#[test]
fn doctor_says_which_controls_are_on_and_applied_here() -> TestResult {
    let home = Home::new(repeat("off"))?;
    let doctor = |online: bool| -> Result<Vec<String>, Box<dyn Error>> {
        let mut command = home.command();
        command.args(["doctor", "--json", "--home"]).arg(&home.path);
        if online {
            command.arg("--online");
        }
        let report: Value = serde_json::from_slice(&command.output()?.stdout)?;
        Ok(report["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|check| check["id"] == "guard_controls")
            .filter_map(|check| check["summary"].as_str().map(str::to_owned))
            .collect())
    };
    let mut settings = repeat("enforce");
    settings["controls"]["failing"] = json!({"mode": "watch"});
    settings["task_alert"] = json!({"mode": "enforce", "threshold_usd": 25});
    home.server.served().settings = Some(settings);
    // An offline check doesn't ask the server.
    assert!(doctor(false)?.is_empty());
    assert_eq!(home.server.served().settings_reads, 0);
    let output = home
        .command()
        .args([
            "hooks", "install", "--agent", "claude", "--mode", "enforce", "--home",
        ])
        .arg(&home.path)
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let lines = doctor(true)?;
    let claude = lines
        .iter()
        .find(|line| line.starts_with("Claude Code"))
        .ok_or("claude")?;
    // This hook works only on this machine.
    assert!(
        claude.contains(
            "stop after 3 identical calls (enforce, not applied here: no connected hook)"
        ),
        "{claude}"
    );
    let codex = lines
        .iter()
        .find(|line| line.starts_with("Codex"))
        .ok_or("codex")?;
    assert!(codex.contains("pause a failing tool (watch, not applied here: this agent doesn't say when a call failed)"), "{codex}");
    assert!(
        codex.contains(
            "alert when a task costs over $25 (enforce, not applied here: no connected hook)"
        ),
        "{codex}"
    );
    assert_eq!(doctor(false)?, lines);
    let setup = home
        .command()
        .args([
            "setup", "--agent", "claude", "--mode", "enforce", "--import", "no", "--url",
        ])
        .arg(&home.server.origin)
        .arg("--home")
        .arg(&home.path)
        .env("GENTRAIL_API_KEY", "synthetic-key")
        .output()?;
    assert!(setup.status.success(), "{setup:?}");
    let lines = doctor(false)?;
    let claude = lines
        .iter()
        .find(|line| line.starts_with("Claude Code"))
        .ok_or("claude")?;
    assert!(
        claude.contains("stop after 3 identical calls (enforce, applied here)"),
        "{claude}"
    );
    assert!(
        claude.contains("alert when a task costs over $25 (enforce, applied here)"),
        "{claude}"
    );
    Ok(())
}
