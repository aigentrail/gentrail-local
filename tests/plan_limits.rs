//! Plan limits of Codex, omp and Claude Code: what a scan shows, what is sent and
//! when, and the Claude Code status line that Gentrail can run.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]
mod support;

use gentrail_local::{
    fix::Agent,
    saas::{Connection, WhenUnreachable},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Seek, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const KEY: &str = "synthetic-key";
/// Longer than any step of a test, and than a machine under load needs.
const SOON: Duration = Duration::from_secs(20);

/// What the server does with a plan limits report.
#[derive(Clone, Copy)]
enum Reply {
    Status(u16),
    Hang,
}

struct Server {
    url: String,
    reports: Arc<Mutex<Vec<String>>>,
    reply: Arc<Mutex<Reply>>,
    /// The home that is connected to it.
    home: Arc<Mutex<PathBuf>>,
    agent: Arc<Mutex<&'static str>>,
}

impl Server {
    fn start(reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let reports = Arc::new(Mutex::new(Vec::new()));
        let reply = Arc::new(Mutex::new(reply));
        let home = Arc::new(Mutex::new(PathBuf::new()));
        let agent = Arc::new(Mutex::new(""));
        let shared = (reports.clone(), reply.clone(), home.clone(), agent.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (reports, reply, home, agent) = shared.clone();
                thread::spawn(move || answer(stream, &reports, &reply, &home, &agent));
            }
        });
        Self {
            url,
            reports,
            reply,
            home,
            agent,
        }
    }

    fn reports(&self) -> Vec<Value> {
        let reports = self.reports.lock().unwrap();
        reports
            .iter()
            .map(|body| serde_json::from_str(body).unwrap())
            .collect()
    }

    fn wait_for(&self, count: usize) -> Vec<Value> {
        wait_until(|| self.reports().len() >= count);
        self.reports()
    }

    fn connect(&self, home: &Path, agent: Agent) {
        *self.home.lock().unwrap() = home.to_owned();
        *self.agent.lock().unwrap() = agent.name();
        connect(&self.url, home, agent);
    }
}

/// Saving happens in this process, so its own environment has to keep the key out
/// of the real keychain of the person who runs the tests.
fn connect(url: &str, home: &Path, agent: Agent) {
    assert_eq!(
        std::env::var("GENTRAIL_CREDSTORE").as_deref(),
        Ok("file"),
        "run these tests with GENTRAIL_CREDSTORE=file"
    );
    Connection::new(agent, url, KEY, None, WhenUnreachable::Allow)
        .unwrap()
        .save(home)
        .unwrap();
}

fn answer(
    stream: std::net::TcpStream,
    reports: &Mutex<Vec<String>>,
    reply: &Mutex<Reply>,
    home: &Mutex<PathBuf>,
    agent: &Mutex<&str>,
) {
    let mut reader = BufReader::new(stream);
    let (mut head, mut length) = (String::new(), 0);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line.to_ascii_lowercase());
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let mut status = 404;
    let mut answer = "{}".to_owned();
    if head.starts_with("post /api/v1/plan-limits ") {
        assert!(head.contains(&format!("authorization: bearer {KEY}\r\n")));
        assert!(head.contains("content-type: application/json\r\n"));
        let body = String::from_utf8(body).unwrap();
        let report: Value = serde_json::from_str(&body).unwrap();
        // For `wait_until_answered`. The sender writes the time of the answer.
        let home = home.lock().unwrap().clone();
        change_state(&home, report["agent"].as_str().unwrap(), |state| {
            state["tried_at"] = json!(0);
        });
        reports.lock().unwrap().push(body);
        let reply = *reply.lock().unwrap();
        match reply {
            Reply::Status(code) => status = code,
            Reply::Hang => thread::sleep(Duration::from_secs(60)),
        }
    } else if head.starts_with("post /api/v1/decide ") {
        status = 200;
        answer = r#"{"decision":"ALLOW"}"#.into();
    } else if head.starts_with("post /v1/traces ") {
        status = 200;
    } else if head.starts_with("get /api/v1/access ") {
        status = 200;
        let agent = format!("gentrail-{}", agent.lock().unwrap());
        answer =
            json!({"agent_id":agent,"organization_id":"org","permissions":["decide"]}).to_string();
    }
    let mut stream = reader.into_inner();
    let length = if status == 204 { 0 } else { answer.len() };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} Synthetic\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{}",
        &answer[..length]
    );
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + SOON;
    while !done() {
        assert!(Instant::now() < deadline, "nothing happened in time");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Settings are never written through a linked folder, such as `/var` on macOS.
fn new_home() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn isolated(program: &str, home: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .current_dir(home)
        .env("HOME", home)
        .env("TMPDIR", std::env::temp_dir())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GENTRAIL_CREDSTORE", "file");
    command
}

fn run(mut command: Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command may end without reading.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

fn gentrail(home: &Path, arguments: &[&str]) -> Output {
    let mut command = isolated(support::gentrail_bin(), home);
    command.args(arguments);
    run(command, b"")
}

/// The output of a command that has to succeed.
fn text(home: &Path, arguments: &[&str]) -> String {
    let output = gentrail(home, arguments);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{arguments:?}: {error}");
    String::from_utf8(output.stdout).unwrap()
}

fn state_path(home: &Path, agent: &str) -> PathBuf {
    home.join(format!(".gentrail/plan-limits/{agent}.json"))
}

/// What is kept about the reports, or null. The separate process can be writing
/// it, and then it is null too.
fn state(home: &Path, agent: &str) -> Value {
    fs::read(state_path(home, agent))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Locks the state, because the separate process can write to it at any time. Does
/// nothing if there is no state yet.
fn change_state(home: &Path, agent: &str, change: impl FnOnce(&mut Value)) {
    let mut options = fs::OpenOptions::new();
    let Ok(mut file) = options.read(true).write(true).open(state_path(home, agent)) else {
        return;
    };
    file.lock().unwrap();
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    // Another process has created it and not written yet.
    let Ok(before) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let mut state = before.clone();
    change(&mut state);
    if state != before {
        file.set_len(0).unwrap();
        file.rewind().unwrap();
        file.write_all(state.to_string().as_bytes()).unwrap();
    }
}

/// As if the last report was long ago.
fn a_minute_passes(home: &Path, agent: &str) {
    change_state(home, agent, |state| {
        let tried_at = state["tried_at"].as_u64().unwrap();
        state["tried_at"] = json!(tried_at.saturating_sub(60));
    });
}

/// Waits for what the separate process writes down after any answer. Until then
/// it could still undo a change of the test.
fn wait_until_answered(home: &Path, agent: &str) {
    wait_until(|| state(home, agent)["tried_at"].as_u64() > Some(0));
}

/// Waits for what the separate process writes down after an answer of 204.
fn wait_until_noted(home: &Path, agent: &str) {
    wait_until(|| state(home, agent)["sent_at"].is_string());
}

mod codex {
    use super::*;

    fn seconds(time: &str) -> i64 {
        time.parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap()
            .timestamp()
    }

    fn header(cwd: &Path) -> Value {
        json!({"timestamp":"2026-12-26T03:00:00Z","type":"session_meta",
            "payload":{"id":"synthetic-session","cwd":cwd}})
    }

    fn count(time: &str, limit: &str, used: Value) -> Value {
        json!({"timestamp":time,"type":"event_msg","payload":{"type":"token_count","info":{
            "last_token_usage":{"input_tokens":50,"output_tokens":8},
            "total_token_usage":{"input_tokens":50,"output_tokens":8,"total_tokens":58}},
            "rate_limits":{"limit_id":limit,"plan_type":"pro",
                "primary":{"used_percent":used,"window_minutes":300,
                    "resets_at":seconds("2026-12-26T06:10:00Z")},
                "secondary":{"used_percent":12.0,"window_minutes":10_080,
                    "resets_at":seconds("2026-12-30T00:00:00Z")},
                "credits":{"has_credits":true,"balance":"synthetic-balance"}}}})
    }

    fn append(home: &Path, name: &str, records: &[Value]) -> PathBuf {
        let path = home.join(format!(".codex/sessions/2026/12/26/{name}.jsonl"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        for record in records {
            writeln!(file, "{record}").unwrap();
        }
        path
    }

    fn session(home: &Path, used: Value) -> PathBuf {
        let records = [
            header(home),
            count("2026-12-26T04:00:00.250Z", "codex", used),
        ];
        append(home, "rollout-synthetic", &records)
    }

    /// Runs the command as the installed connected hook does.
    fn hook(home: &Path, event: &str, transcript: &Path) -> Output {
        let mut command = isolated(support::gentrail_bin(), home);
        command.args(["hook", "--agent", "codex", "--scope", "user"]);
        command.args(["--mode", "enforce", "--home"]).arg(home);
        let mut input = json!({"hook_event_name":event,"session_id":"synthetic-session",
            "transcript_path":transcript});
        if event != "SessionEnd" {
            input["tool_use_id"] = json!("synthetic-call");
            input["tool_name"] = json!("shell");
            input["tool_input"] = json!({"command":"true"});
            input["tool_response"] = json!("done");
        }
        run(command, input.to_string().as_bytes())
    }

    fn quiet(output: &Output) {
        let shown =
            String::from_utf8_lossy(&[&output.stdout[..], &output.stderr].concat()).into_owned();
        assert_eq!((output.status.code(), shown), (Some(0), String::new()));
    }

    fn contract(used: Value) -> Value {
        contract_at("2026-12-26T04:00:00.250Z", used)
    }

    fn contract_at(time: &str, used: Value) -> Value {
        json!({"agent":"codex","limits":[{"limit":"codex","plan":"pro",
            "recorded_at":time,"windows":[
                {"window_minutes":300,"used_percent":used,"resets_at":"2026-12-26T06:10:00Z"},
                {"window_minutes":10_080,"used_percent":12,"resets_at":"2026-12-30T00:00:00Z"}]}]})
    }

    #[test]
    fn a_hook_reports_changed_limits_at_most_once_a_minute() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let path = session(home.path(), json!(42.5));
        quiet(&hook(home.path(), "PreToolUse", &path));
        assert_eq!(server.wait_for(1), [contract(json!(42.5))]);
        wait_until_noted(home.path(), "codex");

        // A change within the minute waits, and so does everything unchanged.
        let repeated = count("2026-12-26T04:05:00Z", "codex", json!(42.5));
        append(home.path(), "rollout-synthetic", &[repeated]);
        a_minute_passes(home.path(), "codex");
        quiet(&hook(home.path(), "PostToolUse", &path));
        let changed = count("2026-12-26T04:00:00Z", "codex", json!(43));
        let path = append(
            home.path(),
            "rollout-changed",
            &[header(home.path()), changed],
        );
        let last = state(home.path(), "codex")["tried_at"].as_u64().unwrap();
        change_state(home.path(), "codex", |state| {
            state["tried_at"] = json!(last + 60);
        });
        quiet(&hook(home.path(), "PostToolUse", &path));
        assert_eq!(server.reports().len(), 1);
        a_minute_passes(home.path(), "codex");
        quiet(&hook(home.path(), "PostToolUse", &path));
        let first = contract_at("2026-12-26T04:00:00Z", json!(43));
        assert_eq!(server.wait_for(2)[1], first);
        wait_until_answered(home.path(), "codex");

        // Another account has none of this yet.
        server.connect(home.path(), Agent::Codex);
        quiet(&hook(home.path(), "PreToolUse", &path));
        assert_eq!(server.wait_for(3)[2], first);
    }

    /// Contract: Home says from when a report is, so a limit that stays the same
    /// for half an hour is sent again with its new time.
    #[test]
    fn an_unchanged_limit_is_confirmed_every_half_hour() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let path = session(home.path(), json!(42.5));
        quiet(&hook(home.path(), "PostToolUse", &path));
        server.wait_for(1);
        wait_until_noted(home.path(), "codex");
        for (time, sent) in [
            ("2026-12-26T04:30:00.249Z", false),
            ("2026-12-26T04:30:00.250Z", true),
        ] {
            append(
                home.path(),
                "rollout-synthetic",
                &[count(time, "codex", json!(42.5))],
            );
            a_minute_passes(home.path(), "codex");
            quiet(&hook(home.path(), "PostToolUse", &path));
            if sent {
                assert_eq!(server.wait_for(2)[1], contract_at(time, json!(42.5)));
            } else {
                assert_eq!(server.reports().len(), 1);
            }
        }
    }

    /// Contract: after the plan is used up, Codex calls only the hook at the end
    /// of the session. That one reports the reached limit without waiting for the
    /// minute, once, and any other change still waits.
    #[test]
    fn the_end_of_a_session_reports_a_reached_limit_at_once() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let path = session(home.path(), json!(98));
        quiet(&hook(home.path(), "PostToolUse", &path));
        server.wait_for(1);
        wait_until_noted(home.path(), "codex");
        let used = |used: Value| {
            let record = count("2026-12-26T04:00:00.500Z", "codex", used);
            append(home.path(), "rollout-synthetic", &[record]);
        };
        let just_now = || {
            change_state(home.path(), "codex", |state| {
                let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
                state["tried_at"] = json!(now);
            });
        };

        just_now();
        used(json!(99.99));
        quiet(&hook(home.path(), "SessionEnd", &path));
        used(json!(100));
        quiet(&hook(home.path(), "PostToolUse", &path));
        assert_eq!(server.reports().len(), 1);
        quiet(&hook(home.path(), "SessionEnd", &path));
        let time = "2026-12-26T04:00:00.500Z";
        assert_eq!(server.wait_for(2)[1], contract_at(time, json!(100)));
        wait_until(|| {
            state(home.path(), "codex")["sent"][0]["windows"][0]["used_basis_points"] == 10_000
        });

        // The next sessions are refused as well.
        just_now();
        used(json!(101));
        quiet(&hook(home.path(), "SessionEnd", &path));
        assert_eq!(server.reports().len(), 2);

        // A limit of the window after that is another one.
        change_state(home.path(), "codex", |state| {
            state["sent"][0]["windows"][0]["resets_at"] = json!("2026-12-26T01:10:00Z");
            state["tried"] = state["sent"].clone();
        });
        quiet(&hook(home.path(), "SessionEnd", &path));
        assert_eq!(server.wait_for(3)[2], contract_at(time, json!(101)));
        wait_until_answered(home.path(), "codex");

        // After the minute the end of a session is like any other hook.
        a_minute_passes(home.path(), "codex");
        used(json!(3));
        quiet(&hook(home.path(), "SessionEnd", &path));
        assert_eq!(server.wait_for(4)[3], contract_at(time, json!(3)));
    }

    /// Contract: the status says what stops an agent from sending its limits, and
    /// nothing of that after a person turned it off.
    #[test]
    fn the_status_says_why_codex_sent_nothing() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let status = || text(home.path(), &["plan-limits", "status"]);
        assert!(status().contains("have no connected hook"), "{}", status());
        text(
            home.path(),
            &[
                "setup",
                "--agent",
                "codex",
                "--mode",
                "observe",
                "--import",
                "no",
                "--url",
                &server.url,
            ],
        );
        // Nothing is wrong before Codex ran.
        assert!(
            status().contains("nothing sent yet\n  Claude Code"),
            "{}",
            status()
        );
        let path = session(home.path(), json!(42.5));
        let missed = "It recorded newer limits at 2026-12-26T04:00:00Z that are not sent yet.";
        assert!(status().contains(missed), "{}", status());
        assert!(
            status().contains("or it doesn't trust them. In Codex, type /hooks"),
            "{}",
            status()
        );
        *server.reply.lock().unwrap() = Reply::Status(500);
        quiet(&hook(home.path(), "PostToolUse", &path));
        server.wait_for(1);
        wait_until_answered(home.path(), "codex");
        assert!(
            status().contains("The last try to send them failed."),
            "{}",
            status()
        );
        *server.reply.lock().unwrap() = Reply::Status(204);
        a_minute_passes(home.path(), "codex");
        quiet(&hook(home.path(), "PostToolUse", &path));
        wait_until_noted(home.path(), "codex");
        let healthy = status();
        assert!(!healthy.contains("recorded newer"), "{healthy}");
        assert!(!healthy.contains("trust"), "{healthy}");
        let settings = home.path().join(".codex/hooks.json");
        let installed: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
        for (missing, problem) in [
            (
                &["SessionEnd"][..],
                "can miss that you reached a plan limit",
            ),
            (
                &["Stop", "SessionEnd"][..],
                "can't alert on an expensive task",
            ),
        ] {
            let mut earlier = installed.clone();
            for event in missing {
                earlier["hooks"].as_object_mut().unwrap().remove(*event);
            }
            fs::write(&settings, earlier.to_string()).unwrap();
            let status = status();
            assert!(status.contains(problem), "{status}");
            let fix = "fix: gentrail setup --agent codex --mode observe --import no";
            assert!(status.contains(fix), "{status}");
        }
        let mut edited = installed.clone();
        edited["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"] = json!(2);
        fs::write(&settings, edited.to_string()).unwrap();
        assert!(status().contains("was edited by hand"), "{}", status());

        // Nobody has to add a hook that reports only what is turned off.
        let mut earlier = installed;
        earlier["hooks"]
            .as_object_mut()
            .unwrap()
            .remove("SessionEnd");
        fs::write(&settings, earlier.to_string()).unwrap();
        let hooks = || text(home.path(), &["hooks", "status", "--agent", "codex"]);
        assert!(hooks().contains("\"outdated\": true"), "{}", hooks());
        let off = text(home.path(), &["plan-limits", "off"]);
        assert!(!off.contains("fix:"), "{off}");
        assert!(!hooks().contains("outdated"), "{}", hooks());
    }

    #[test]
    fn a_hook_reads_only_session_files_of_codex() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let session = session(home.path(), json!(42.5));
        let outside = home.path().join("elsewhere.jsonl");
        fs::copy(&session, &outside).unwrap();
        let link = session.with_file_name("rollout-link.jsonl");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        for path in [&outside, &link, &home.path().join("missing.jsonl")] {
            quiet(&hook(home.path(), "PreToolUse", path));
        }
        assert_eq!(state(home.path(), "codex")["tried_at"], Value::Null);
        assert!(server.reports().is_empty());
    }

    #[test]
    fn a_server_that_does_not_help_is_neither_heard_nor_waited_for() {
        let server = Server::start(Reply::Hang);
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let path = session(home.path(), json!(42.5));
        for (index, reply) in [
            Reply::Hang,
            Reply::Status(404),
            Reply::Status(401),
            Reply::Status(400),
            Reply::Status(500),
            Reply::Status(200),
        ]
        .into_iter()
        .enumerate()
        {
            *server.reply.lock().unwrap() = reply;
            if index > 0 {
                a_minute_passes(home.path(), "codex");
            }
            // This waits until nobody holds the output of the hook any more.
            let started = Instant::now();
            quiet(&hook(home.path(), "PreToolUse", &path));
            assert!(started.elapsed() < Duration::from_secs(4));
            // Every answer but 204 means that it was not sent.
            server.wait_for(index + 1);
            if index > 0 {
                wait_until_answered(home.path(), "codex");
            }
        }
        assert_eq!(state(home.path(), "codex")["sent"], json!([]));

        // The server can't tell whose key it is. Only a command says so.
        let status = || text(home.path(), &["plan-limits", "status"]);
        assert!(status().contains("Codex: connected, nothing sent yet"));
        *server.reply.lock().unwrap() = Reply::Status(403);
        a_minute_passes(home.path(), "codex");
        quiet(&hook(home.path(), "PreToolUse", &path));
        wait_until(|| state(home.path(), "codex")["no_owner"] == true);
        assert!(status().contains("gentrail saas login --agent codex"));
        *server.reply.lock().unwrap() = Reply::Status(204);
        a_minute_passes(home.path(), "codex");
        quiet(&hook(home.path(), "PreToolUse", &path));
        wait_until_noted(home.path(), "codex");
        assert!(status().contains("Codex: last sent"));

        // Nobody listens at all.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        connect(&url, home.path(), Agent::Codex);
        quiet(&hook(home.path(), "PostToolUse", &path));
        assert!(state(home.path(), "codex")["tried_at"].is_u64());
    }

    #[test]
    fn nothing_is_sent_without_a_connected_hook_or_when_turned_off() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        let path = session(home.path(), json!(42.5));
        quiet(&hook(home.path(), "PreToolUse", &path));
        assert!(!home.path().join(".gentrail/plan-limits").exists());

        server.connect(home.path(), Agent::Codex);
        let off = text(home.path(), &["plan-limits", "off"]);
        assert!(off.starts_with("Plan limits are not sent."), "{off}");
        quiet(&hook(home.path(), "PreToolUse", &path));
        text(
            home.path(),
            &["history-import", "--agent", "codex", "--all"],
        );
        assert!(!state_path(home.path(), "codex").exists());
        assert!(server.reports().is_empty());

        let on = text(home.path(), &["plan-limits", "on"]);
        assert!(on.contains("Codex: connected, nothing sent yet"), "{on}");
        assert!(on.contains("Claude Code: not connected"), "{on}");
        quiet(&hook(home.path(), "PreToolUse", &path));
        server.wait_for(1);
        wait_until_noted(home.path(), "codex");
        let status = text(home.path(), &["plan-limits", "status"]);
        assert!(status.contains("Codex: last sent 20"), "{status}");
    }

    #[test]
    fn a_limit_that_the_server_would_refuse_is_left_out() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let time = "2026-12-26T04:00:00Z";
        let change = |limit: &str, key: &str, value: Value| {
            let mut record = count(time, limit, json!(1));
            record["payload"]["rate_limits"]["primary"][key] = value;
            record
        };
        let ahead: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
        let mut future = count(time, "future", json!(1));
        let ahead = ahead + chrono::Duration::minutes(6);
        future["timestamp"] = json!(ahead.to_rfc3339());
        for key in ["primary", "secondary"] {
            future["payload"]["rate_limits"][key]["resets_at"] = json!(ahead.timestamp() + 60);
        }
        let refused = [
            change("no-length", "window_minutes", json!(0)),
            change("long", "window_minutes", json!(u64::MAX)),
            change("far", "resets_at", json!(1_000_000_000_000_i64)),
            future,
        ];
        let path = append(
            home.path(),
            "rollout-refused",
            &[&[header(home.path())], &refused[..]].concat(),
        );
        quiet(&hook(home.path(), "PreToolUse", &path));
        assert_eq!(state(home.path(), "codex")["tried_at"], Value::Null);
        // The others still get through.
        session(home.path(), json!(42.5));
        text(
            home.path(),
            &["history-import", "--agent", "codex", "--all"],
        );
        assert_eq!(server.reports(), [contract(json!(42.5))]);
    }

    #[test]
    fn an_import_reports_the_newest_limits_in_its_scope() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Codex);
        let project = home.path().join("project");
        fs::create_dir(&project).unwrap();
        let record = |time, limit, used| count(time, limit, json!(used));
        append(
            home.path(),
            "rollout-1",
            &[
                header(&project),
                record("2026-12-26T01:00:00Z", "codex_other", 0.55),
                record("2026-12-26T02:00:00Z", "codex", 30.0),
            ],
        );
        session(home.path(), json!(42.5));
        let import = |scope: &str, extra: &[&str]| {
            let mut command = isolated(support::gentrail_bin(), home.path());
            command.current_dir(&project);
            command.args(["history-import", "--agent", "codex", "--all", "--scope"]);
            command.arg(scope).args(extra);
            let output = run(command, b"");
            assert!(output.status.success());
            assert!(!String::from_utf8_lossy(&output.stdout).contains("limit"));
        };
        import("user", &["--dry-run"]);
        assert!(server.reports().is_empty());
        import("user", &[]);
        // An import waits for its own report. This one doesn't wait a minute.
        let reports = server.reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["limits"][0], contract(json!(42.5))["limits"][0]);
        let other = &reports[0]["limits"][1];
        assert_eq!(other["limit"], "codex_other");
        assert_eq!(other["windows"][0]["used_percent"], json!(0.55));
        assert_eq!(reports[0]["limits"].as_array().unwrap().len(), 2);
        import("dir", &[]);
        let scoped = &server.reports()[1]["limits"];
        let used = |index: usize| scoped[index]["windows"][0]["used_percent"].clone();
        assert_eq!((used(0), used(1)), (json!(30), json!(0.55)));
        for report in &server.reports() {
            let report = report.to_string();
            assert!(!report.contains("balance") && !report.contains("synthetic"));
        }
        // An older server doesn't change the result.
        *server.reply.lock().unwrap() = Reply::Status(404);
        import("user", &[]);
        assert_eq!(server.reports().len(), 3);
    }
}

mod omp {
    use super::*;

    const HOUR: i64 = 3_600_000;

    fn now() -> i64 {
        let now: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
        now.timestamp_millis()
    }

    fn time(milliseconds: i64) -> String {
        chrono::DateTime::from_timestamp_millis(milliseconds)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    }

    fn database(home: &Path) -> rusqlite::Connection {
        let folder = home.join(".omp/agent");
        fs::create_dir_all(&folder).unwrap();
        let database = rusqlite::Connection::open(folder.join("agent.db")).unwrap();
        database
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS auth_credentials (data TEXT);
                INSERT INTO auth_credentials VALUES ('synthetic-login');
                CREATE TABLE IF NOT EXISTS usage_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at INTEGER NOT NULL,
                    provider TEXT NOT NULL, account_key TEXT NOT NULL, email TEXT,
                    account_id TEXT, limit_id TEXT NOT NULL, label TEXT NOT NULL,
                    window_label TEXT, used_fraction REAL, status TEXT, resets_at INTEGER);",
            )
            .unwrap();
        database
    }

    /// Both windows end a whole number of seconds after the epoch.
    fn record(home: &Path, recorded_at: i64, five: f64) {
        let database = database(home);
        for (id, label, used) in [
            ("openai-codex:primary", "5 hours", five),
            ("openai-codex:secondary", "7 days", 0.12),
            ("openai-codex:spend-cap", "Monthly", 0.77),
        ] {
            database
                .execute(
                    "INSERT INTO usage_history (recorded_at, provider, account_key, email,
                        account_id, limit_id, label, window_label, used_fraction, resets_at)
                    VALUES (?1, 'openai-codex', 'oauth|synthetic-account', 'synthetic@example.com',
                        'synthetic-account', ?2, ?3, ?3, ?4, 1900000000123)",
                    rusqlite::params![recorded_at, id, label, used],
                )
                .unwrap();
        }
    }

    fn contract(recorded_at: i64, used: Value) -> Value {
        json!({"agent":"omp","limits":[{"limit":"openai-codex","plan":null,
            "recorded_at":time(recorded_at),"windows":[
                {"window_minutes":300,"used_percent":used,"resets_at":"2030-03-17T17:46:40Z"},
                {"window_minutes":10_080,"used_percent":12,"resets_at":"2030-03-17T17:46:40Z"}]}]})
    }

    /// Runs the command as the installed connected extension does after a response.
    fn respond(home: &Path, agent: &str) {
        let output = responding(home, agent, "stop", 12)
            .wait_with_output()
            .unwrap();
        let shown = [&output.stdout[..], &output.stderr].concat();
        assert_eq!((output.status.code(), &shown[..]), (Some(0), &b""[..]));
    }

    fn responding(home: &Path, agent: &str, reason: &str, tokens: u64) -> std::process::Child {
        static RESPONSES: AtomicI64 = AtomicI64::new(1_800_000_000_000);
        let timestamp = RESPONSES.fetch_add(1, Ordering::Relaxed);
        let session = home.join(format!(".{agent}/agent/sessions/synthetic/session.jsonl"));
        fs::create_dir_all(session.parent().unwrap()).unwrap();
        let start = json!({"type":"session","version":3,"id":"session",
            "timestamp":"2027-01-15T08:00:00Z","cwd":home});
        let response = json!({"type":"message","id":timestamp.to_string(),
            "timestamp":"2027-01-15T08:00:01Z","message":{"role":"assistant",
                "provider":"openai-codex","model":"synthetic","stopReason":reason,
                "timestamp":timestamp,"content":[],"usage":{"input":tokens,"output":0,
                    "cacheRead":0,"cacheWrite":0,"totalTokens":tokens}}});
        fs::write(&session, format!("{start}\n{response}\n")).unwrap();
        let event = json!({"hook_event_name":"MessageEnd","session_file":session,
            "timestamp":timestamp});
        let mut command = isolated(support::gentrail_bin(), home);
        command.args(["hook", "--agent", agent, "--scope", "user"]);
        command.args(["--mode", "enforce", "--home"]).arg(home);
        command.env("GENTRAIL_HOOK_EVENT", event.to_string());
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.spawn().unwrap()
    }

    /// Contract: after a response, the limits that omp recorded are sent if they
    /// changed, at most once a minute. A limit that was just reached doesn't wait,
    /// because omp stops then. Nothing says whose account it is.
    #[test]
    fn a_response_reports_changed_limits_and_a_reached_one_at_once() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Omp);
        respond(home.path(), "omp");
        assert_eq!(state(home.path(), "omp")["tried_at"], Value::Null);

        let start = now() - HOUR;
        record(home.path(), start, 0.425);
        respond(home.path(), "omp");
        assert_eq!(server.wait_for(1), [contract(start, json!(42.5))]);
        wait_until_noted(home.path(), "omp");

        record(home.path(), start + 1, 0.99);
        respond(home.path(), "omp");
        record(home.path(), start + 2, 1.0);
        respond(home.path(), "omp");
        assert_eq!(server.wait_for(2)[1], contract(start + 2, json!(100)));
        wait_until_answered(home.path(), "omp");
        // The same again waits, also after a minute.
        record(home.path(), start + 3, 1.0);
        respond(home.path(), "omp");
        a_minute_passes(home.path(), "omp");
        respond(home.path(), "omp");
        record(home.path(), start + 4, 0.0);
        respond(home.path(), "omp");
        assert_eq!(server.wait_for(3)[2], contract(start + 4, json!(0)));
        wait_until_answered(home.path(), "omp");
        for private in ["synthetic", "example", "77"] {
            let reports = json!(server.reports()).to_string();
            assert!(!reports.contains(private), "{reports}");
        }
    }

    /// Contract: omp asks for its limits again after a refused request, so a
    /// reached limit is only there some seconds after the response.
    #[test]
    fn a_limit_that_a_failed_response_reached_is_reported() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Omp);
        let start = now() - HOUR;
        record(home.path(), start, 0.97);
        respond(home.path(), "omp");
        server.wait_for(1);
        wait_until_noted(home.path(), "omp");
        // A limit that is only new waits for the minute.
        database(home.path())
            .execute(
                "INSERT INTO usage_history (recorded_at, provider, account_key, limit_id, label,
                    window_label, used_fraction)
                VALUES (?1, 'cursor', 'oauth', 'cursor:usd:individual-auto', '', 'Monthly', 0.5)",
                [start],
            )
            .unwrap();
        let mut failed = responding(home.path(), "omp", "error", 0);
        thread::sleep(Duration::from_secs(4));
        record(home.path(), start + 1, 1.0);
        assert!(failed.wait().unwrap().success());
        assert_eq!(server.wait_for(2)[1], contract(start + 1, json!(100)));
    }

    #[test]
    fn nothing_is_sent_without_a_connection_or_when_turned_off_or_old() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        record(home.path(), now() - 25 * HOUR, 0.1);
        respond(home.path(), "omp");
        server.connect(home.path(), Agent::Omp);
        server.connect(home.path(), Agent::Pi);
        respond(home.path(), "omp");
        record(home.path(), now(), 0.2);
        respond(home.path(), "pi");
        text(home.path(), &["plan-limits", "off"]);
        respond(home.path(), "omp");
        text(home.path(), &["history-import", "--agent", "omp", "--all"]);
        for agent in ["omp", "pi"] {
            assert_eq!(state(home.path(), agent)["tried_at"], Value::Null);
        }
        assert!(server.reports().is_empty());
        text(home.path(), &["plan-limits", "on"]);
        respond(home.path(), "omp");
        server.wait_for(1);
    }

    #[test]
    fn an_import_reports_the_limits_in_its_time() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Omp);
        let old = now() - 40 * 24 * HOUR;
        record(home.path(), old, 0.3);
        let import = |extra: &[&str]| {
            let arguments = [&["history-import", "--agent", "omp"], extra].concat();
            let output = text(home.path(), &arguments);
            assert!(!output.contains("limit"), "{output}");
        };
        import(&[]);
        import(&["--all", "--dry-run"]);
        assert!(server.reports().is_empty());
        import(&["--all"]);
        assert_eq!(server.reports(), [contract(old, json!(30))]);
        // An older server doesn't change the result.
        *server.reply.lock().unwrap() = Reply::Status(400);
        import(&["--all"]);
        assert_eq!(server.reports().len(), 2);
    }

    /// Contract: the status says what stops omp from sending its limits.
    #[test]
    fn the_status_says_why_omp_sent_nothing() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        let status = || text(home.path(), &["plan-limits", "status"]);
        assert!(status().contains("  omp: not connected\n"), "{}", status());
        server.connect(home.path(), Agent::Omp);
        assert!(status().contains("have no connected hook"), "{}", status());
        text(
            home.path(),
            &[
                "setup",
                "--agent",
                "omp",
                "--mode",
                "observe",
                "--import",
                "no",
                "--url",
                &server.url,
            ],
        );
        assert!(
            status().contains("Its own records have none from the last day."),
            "{}",
            status()
        );
        record(home.path(), now() - 25 * HOUR, 0.1);
        assert!(status().contains("none from the last day"), "{}", status());
        record(home.path(), now(), 0.1);
        assert!(
            status().contains("that are not sent yet.\n    The next response in omp sends them."),
            "{}",
            status()
        );
        assert!(status().contains("Restart omp"), "{}", status());
        respond(home.path(), "omp");
        wait_until_noted(home.path(), "omp");
        let healthy = status();
        assert!(healthy.contains("  omp: last sent "), "{healthy}");
        assert!(!healthy.contains("recorded"), "{healthy}");
    }

    /// Contract: a server that refuses a reached limit gets it once a minute, not
    /// after each response.
    #[test]
    fn a_refused_report_waits_for_the_next_minute() {
        let server = Server::start(Reply::Status(403));
        let home = new_home();
        server.connect(home.path(), Agent::Omp);
        record(home.path(), now(), 1.0);
        for _ in 0..3 {
            respond(home.path(), "omp");
            wait_until(|| state(home.path(), "omp")["no_owner"] == true);
        }
        thread::sleep(Duration::from_secs(1));
        assert_eq!(server.reports().len(), 1);
    }

    /// Contract: the server takes eight limits at once, so more go in parts.
    #[test]
    fn more_than_eight_limits_are_all_sent() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Omp);
        let database = database(home.path());
        for account in 0..5 {
            for id in ["anthropic:5h", "anthropic:7d:opus"] {
                database
                    .execute(
                        "INSERT INTO usage_history (recorded_at, provider, account_key,
                            limit_id, label, window_label, used_fraction)
                        VALUES (?1, 'anthropic', ?2, ?3, '5 Hour', '5 Hour', 0.5)",
                        rusqlite::params![now(), format!("oauth|account:{account}"), id],
                    )
                    .unwrap();
            }
        }
        respond(home.path(), "omp");
        let sent: Vec<usize> = server
            .wait_for(2)
            .iter()
            .map(|report| report["limits"].as_array().unwrap().len())
            .collect();
        assert_eq!(sent, [8, 2]);
    }

    #[test]
    fn a_scan_shows_the_limits_of_omp() {
        let home = new_home();
        let scan = |extra: &[&str]| -> Value {
            let arguments = [&["scan", "--json"], extra].concat();
            let mut report: Value = serde_json::from_str(&text(home.path(), &arguments)).unwrap();
            report["usage"]["plan_limits"].take()
        };
        assert_eq!(scan(&[]), Value::Null);
        // Also right after omp recorded them.
        let recorded_at = now();
        record(home.path(), recorded_at, 0.425);
        let limits = scan(&["--agent", "omp"]);
        let mut expected = contract(recorded_at, json!(42.5))["limits"][0].take();
        expected["agent"] = json!("omp");
        expected["windows"][1]["used_percent"] = json!(12.0);
        assert_eq!(limits, json!([expected]));
        assert_eq!(scan(&[]), limits);
        assert_eq!(scan(&["--agent", "claude"]), Value::Null);
        assert_eq!(scan(&["--as-of", "2026-01-31T00:00:00Z"]), Value::Null);
    }
}

mod claude {
    use super::*;

    fn status(session: &str, five: Value, week: Value) -> Value {
        json!({"session_id":session,"model":{"display_name":"Synthetic"},"rate_limits":{
            "five_hour":{"used_percentage":five,"resets_at":1_900_000_000},
            "seven_day":{"used_percentage":week,"resets_at":1_900_500_000},
            "spend_limit":{"used_percentage":62.8,"used_usd":314.12,"limit_usd":500}}})
    }

    fn settings_path(home: &Path) -> PathBuf {
        home.join(".claude/settings.json")
    }

    fn write_settings(home: &Path, text: &str) {
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(settings_path(home), text).unwrap();
    }

    fn settings(home: &Path) -> Value {
        serde_json::from_slice(&fs::read(settings_path(home)).unwrap()).unwrap()
    }

    /// Runs the status line in the settings as Claude Code does.
    fn show(home: &Path, input: &[u8]) -> Output {
        let command = settings(home)["statusLine"]["command"].clone();
        let mut shell = isolated("/bin/sh", home);
        shell.arg("-c").arg(command.as_str().unwrap());
        run(shell, input)
    }

    fn refused(home: &Path, arguments: &[&str]) -> String {
        let output = gentrail(home, arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    }

    /// The copies of settings from before an install.
    fn kept(home: &Path) -> Vec<PathBuf> {
        let entries = fs::read_dir(home.join(".gentrail/status-line")).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }

    const INSTALL: [&str; 2] = ["status-line", "install"];
    const REMOVE: [&str; 2] = ["status-line", "remove"];

    #[test]
    fn without_an_earlier_command_one_short_line_is_shown() {
        let home = new_home();
        let installed = text(home.path(), &INSTALL);
        assert!(installed.contains("Nothing is sent"), "{installed}");
        for (input, expected) in [
            (
                status("a", json!(42.9), json!(12)).to_string(),
                "5h 42% · week 12%\n",
            ),
            (
                json!({"rate_limits":{"seven_day":{"used_percentage":100}}}).to_string(),
                "week 100%\n",
            ),
            (json!({"session_id":"b"}).to_string(), "\n"),
            ("not JSON".to_owned(), "\n"),
            (String::new(), "\n"),
        ] {
            let output = show(home.path(), input.as_bytes());
            assert!(output.status.success() && output.stderr.is_empty());
            assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
        }
        text(home.path(), &REMOVE);
        assert!(!settings_path(home.path()).exists());
    }

    #[test]
    fn an_earlier_command_runs_as_if_gentrail_was_not_there() {
        let home = new_home();
        // Its own quotes, a comment at the end, raw bytes and an exit code.
        let earlier =
            r#"cat > "in put"; printf 'it'"'"'s \377 %s' "$PWD"; echo no >&2; exit 3 # end"#;
        let before = json!({"statusLine":{"type":"command","command":earlier}});
        write_settings(home.path(), &before.to_string());
        let mut input = status("a", json!(42.5), json!(12)).to_string().into_bytes();
        // More than a pipe holds, and not even text.
        input.extend(vec![0xff; 300_000]);
        let plain = show(home.path(), &input);
        assert_eq!(plain.status.code(), Some(3));
        assert!(plain.stdout.contains(&0xff));
        assert_eq!(fs::read(home.path().join("in put")).unwrap(), input);
        fs::remove_file(home.path().join("in put")).unwrap();

        text(home.path(), &INSTALL);
        for damaged in [false, true] {
            if damaged {
                // Not even a broken state of ours gets in the way.
                let folder = home.path().join(".gentrail/plan-limits");
                let _ = fs::remove_dir_all(&folder);
                fs::write(folder, "not a folder").unwrap();
            }
            let wrapped = show(home.path(), &input);
            assert_eq!(wrapped.status.code(), Some(3));
            assert_eq!(wrapped.stdout, plain.stdout);
            assert_eq!(wrapped.stderr, plain.stderr);
            assert_eq!(fs::read(home.path().join("in put")).unwrap(), input);
        }
    }

    #[test]
    fn a_command_that_hangs_can_be_stopped_as_before() {
        let server = Server::start(Reply::Hang);
        let home = new_home();
        server.connect(home.path(), Agent::Claude);
        let earlier = "echo $$ > pid.tmp; mv pid.tmp pid; exec sleep 30";
        let before = json!({"statusLine":{"type":"command","command":earlier}});
        write_settings(home.path(), &before.to_string());
        text(home.path(), &INSTALL);
        let command = settings(home.path())["statusLine"]["command"].clone();
        let mut child = isolated("/bin/sh", home.path())
            .arg("-c")
            .arg(command.as_str().unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = status("a", json!(42.5), json!(12)).to_string();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        wait_until(|| home.path().join("pid").exists());
        // It has the process that Claude Code started, so nothing is left over.
        let pid = fs::read_to_string(home.path().join("pid")).unwrap();
        assert_eq!(pid.trim(), child.id().to_string());
        child.kill().unwrap();
        let started = Instant::now();
        let mut shown = Vec::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut shown)
            .unwrap();
        child.wait().unwrap();
        assert!(shown.is_empty() && started.elapsed() < Duration::from_secs(4));
        // Stopping it doesn't stop the report.
        assert_eq!(server.wait_for(1)[0]["agent"], "claude");
    }

    #[test]
    fn the_earlier_command_still_runs_without_gentrail() {
        let home = new_home();
        let binary = home.path().join("it's here/gentrail");
        fs::create_dir(binary.parent().unwrap()).unwrap();
        let earlier = "cat; exit 4 # end";
        for before in [
            json!({}),
            json!({"statusLine":{"type":"command","command":earlier}}),
        ] {
            write_settings(home.path(), &before.to_string());
            // Another process makes the copy. If this one did, a fork in another
            // test could hold it open, and Linux doesn't run such a file.
            let copy = Command::new("cp")
                .arg(support::gentrail_bin())
                .arg(&binary)
                .status();
            assert!(copy.unwrap().success());
            let mut install = isolated(binary.to_str().unwrap(), home.path());
            install.args(INSTALL);
            assert!(run(install, b"").status.success());
            fs::remove_file(&binary).unwrap();
            let output = show(home.path(), b"synthetic");
            assert!(output.stderr.is_empty());
            if before == json!({}) {
                assert!(output.stdout.is_empty());
            } else {
                assert_eq!(output.stdout, b"synthetic");
                assert_eq!(output.status.code(), Some(4));
            }
            text(home.path(), &REMOVE);
            assert_eq!(settings(home.path()), before);
        }
    }

    #[test]
    fn a_connected_status_line_reports_changes_once_a_minute() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Claude);
        let installed = text(home.path(), &INSTALL);
        assert!(
            installed.contains("gentrail plan-limits off"),
            "{installed}"
        );
        let show = |session: &str, five: Value| {
            let input = status(session, five, json!(12.0)).to_string();
            let output = show(home.path(), input.as_bytes());
            assert!(output.status.success() && output.stderr.is_empty());
        };
        show("a", json!(42.5));
        let mut report = server.wait_for(1).remove(0);
        let recorded = report["limits"][0]["recorded_at"].take();
        let recorded: chrono::DateTime<chrono::Utc> = recorded.as_str().unwrap().parse().unwrap();
        let age = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()) - recorded;
        assert!((0..60).contains(&age.num_seconds()));
        assert_eq!(
            report,
            json!({"agent":"claude","limits":[{"limit":null,"plan":null,"recorded_at":null,
                "windows":[
                    {"window_minutes":300,"used_percent":42.5,"resets_at":"2030-03-17T17:46:40Z"},
                    {"window_minutes":10_080,"used_percent":12,
                        "resets_at":"2030-03-23T12:40:00Z"}]}]})
        );
        wait_until_noted(home.path(), "claude");
        show("a", json!(43));
        a_minute_passes(home.path(), "claude");
        show("b", json!(42.5));
        a_minute_passes(home.path(), "claude");
        assert_eq!(server.reports().len(), 1);
        show("a", json!(44));
        let reports = server.wait_for(2);
        assert_eq!(reports[1]["limits"][0]["windows"][0]["used_percent"], 44);
    }

    #[test]
    fn a_slow_or_refusing_server_does_not_hold_up_the_status_line() {
        let home = new_home();
        let server = Server::start(Reply::Hang);
        server.connect(home.path(), Agent::Claude);
        text(home.path(), &INSTALL);
        for (index, reply) in [Reply::Hang, Reply::Status(404), Reply::Status(403)]
            .into_iter()
            .enumerate()
        {
            *server.reply.lock().unwrap() = reply;
            if index > 0 {
                a_minute_passes(home.path(), "claude");
            }
            let input = status("a", json!(index), json!(12)).to_string();
            let started = Instant::now();
            let output = show(home.path(), input.as_bytes());
            assert!(started.elapsed() < Duration::from_secs(4));
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("5h {index}% · week 12%\n")
            );
            assert!(output.stderr.is_empty());
            server.wait_for(index + 1);
            if index > 0 {
                wait_until_answered(home.path(), "claude");
            }
        }
        assert_eq!(state(home.path(), "claude")["sent"], json!([]));
        wait_until(|| state(home.path(), "claude")["no_owner"] == true);
        let status = text(home.path(), &["status-line", "status"]);
        assert!(
            status.contains("gentrail saas login --agent claude"),
            "{status}"
        );
        // A new sign-in starts again.
        server.connect(home.path(), Agent::Claude);
        let status = text(home.path(), &["plan-limits", "status"]);
        assert!(
            status.contains("Claude Code: connected, nothing sent yet"),
            "{status}"
        );
        // Without the status line there is nothing to send.
        assert!(status.contains("not `claude -p`"), "{status}");
        text(home.path(), &["status-line", "remove"]);
        let status = text(home.path(), &["plan-limits", "status"]);
        assert!(
            status.contains("fix: gentrail status-line install\n"),
            "{status}"
        );
        // The command must not change another home than the one it is about.
        let place = home.path().to_str().unwrap();
        let status = text(home.path(), &["plan-limits", "status", "--home", place]);
        let fix = format!("fix: gentrail status-line install --home '{place}'\n");
        assert!(status.contains(&fix), "{status}");
        fs::write(home.path().join(".claude/settings.json"), "{").unwrap();
        let status = text(home.path(), &["plan-limits", "status"]);
        assert!(
            status.contains("can't be read: invalid agent settings JSON"),
            "{status}"
        );
    }

    #[test]
    fn installing_and_removing_puts_the_exact_settings_back() {
        for before in [
            "{\n  \"z\": 1,\n  \"statusLine\": {\"command\": \"echo \\u00e9\", \"type\": \"command\", \"padding\": 2},\n  \"a\": [1.50]\n}",
            "{\"model\":\"synthetic\"}",
            "{}\n",
        ] {
            let home = new_home();
            write_settings(home.path(), before);
            let line = settings(home.path()).get("statusLine").cloned();
            // A preview shows both values and writes nothing at all.
            let preview = text(home.path(), &["status-line", "install", "--dry-run"]);
            assert!(preview.contains("Nothing was changed"), "{preview}");
            assert!(preview.contains("status-line run"), "{preview}");
            assert_eq!(
                fs::read_to_string(settings_path(home.path())).unwrap(),
                before
            );
            assert!(!home.path().join(".gentrail").exists());
            assert_eq!(
                fs::read_dir(home.path().join(".claude")).unwrap().count(),
                1
            );

            text(home.path(), &INSTALL);
            // Settings can hold secrets, so only this person can read the copy.
            for copy in kept(home.path()) {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(copy.metadata().unwrap().permissions().mode() & 0o777, 0o600);
                assert_eq!(fs::read_to_string(copy).unwrap(), before);
            }
            assert_eq!(kept(home.path()).len(), 1);
            let installed = settings(home.path());
            // Again, or as an update, it never wraps itself.
            text(home.path(), &INSTALL);
            assert_eq!(settings(home.path()), installed);
            assert_eq!(
                installed["statusLine"]["padding"],
                line.as_ref()
                    .map_or(Value::Null, |line| line["padding"].clone())
            );
            let status = text(home.path(), &["status-line", "status"]);
            assert!(status.contains("is installed in"), "{status}");
            assert_eq!(status.contains("still runs"), line.is_some());
            let preview = text(home.path(), &["status-line", "remove", "--dry-run"]);
            assert!(preview.contains("Nothing was changed"), "{preview}");
            assert_eq!(settings(home.path()), installed);

            text(home.path(), &REMOVE);
            assert_eq!(
                fs::read_to_string(settings_path(home.path())).unwrap(),
                before
            );
            assert_eq!(kept(home.path()).len(), 0);
            let again = text(home.path(), &REMOVE);
            assert!(again.contains("is not installed"), "{again}");
            assert_eq!(
                fs::read_to_string(settings_path(home.path())).unwrap(),
                before
            );
        }
    }

    #[test]
    fn changes_of_the_person_in_between_are_kept() {
        let earlier = json!({"type":"command","command":"echo mine","padding":2});
        let install = || {
            let home = new_home();
            write_settings(home.path(), &json!({"statusLine":earlier}).to_string());
            text(home.path(), &INSTALL);
            home
        };
        let edit = |home: &Path, change: &dyn Fn(&mut Value)| {
            let mut value = settings(home);
            change(&mut value);
            write_settings(home, &value.to_string());
        };

        // Other settings, and other fields of the status line.
        let home = install();
        edit(home.path(), &|value| {
            value["model"] = json!("synthetic");
            value["statusLine"]["padding"] = json!(0);
        });
        text(home.path(), &REMOVE);
        assert_eq!(
            settings(home.path()),
            json!({"model":"synthetic","statusLine":{"type":"command","command":"echo mine","padding":0}})
        );

        // Another command, no status line, and one that isn't a command.
        for changed in [
            Some(json!({"type":"command","command":"echo new"})),
            None,
            Some(json!({"type":"synthetic"})),
        ] {
            let home = install();
            edit(home.path(), &|value| match &changed {
                Some(line) => value["statusLine"] = line.clone(),
                None => drop(value.as_object_mut().unwrap().remove("statusLine")),
            });
            let bytes = fs::read(settings_path(home.path())).unwrap();
            let removed = text(home.path(), &REMOVE);
            assert!(removed.contains("is not installed"), "{removed}");
            assert_eq!(removed.contains("was not changed"), changed.is_some());
            assert_eq!(fs::read(settings_path(home.path())).unwrap(), bytes);
        }

        // An edit of our own command is theirs to sort out.
        let home = install();
        edit(home.path(), &|value| {
            let command = value["statusLine"]["command"].as_str().unwrap();
            value["statusLine"]["command"] = json!(format!("date; {command}"));
        });
        let bytes = fs::read(settings_path(home.path())).unwrap();
        for arguments in [INSTALL, REMOVE] {
            assert!(refused(home.path(), &arguments).contains("was edited"));
        }
        let status = text(home.path(), &["status-line", "status"]);
        assert!(status.contains("edited by hand"), "{status}");
        assert_eq!(fs::read(settings_path(home.path())).unwrap(), bytes);
    }

    #[test]
    fn settings_that_cannot_be_kept_are_refused() {
        let long = json!({"statusLine":{"type":"command","command":"x".repeat(9000)}}).to_string();
        for (before, reason) in [
            ("{\"statusLine\":", "invalid agent settings JSON"),
            ("[]", "invalid agent settings JSON"),
            ("{\"disableAllHooks\":true}", "disableAllHooks"),
            ("{\"statusLine\":{\"type\":\"synthetic\"}}", "not a command"),
            ("{\"statusLine\":\"echo\"}", "not a command"),
            (&long, "too long"),
        ] {
            let home = new_home();
            write_settings(home.path(), before);
            for arguments in [&["status-line", "install", "--dry-run"][..], &INSTALL] {
                let error = refused(home.path(), arguments);
                assert!(error.contains(reason), "{error}");
            }
            assert_eq!(
                fs::read_to_string(settings_path(home.path())).unwrap(),
                before
            );
            assert!(!home.path().join(".gentrail").exists());
        }
        let home = new_home();
        for arguments in [
            &["status-line"][..],
            &["status-line", "enable"],
            &["status-line", "status", "--dry-run"],
            &["plan-limits", "maybe"],
            &["plan-limits", "on", "--agent", "codex"],
        ] {
            refused(home.path(), arguments);
        }
    }

    #[test]
    fn a_project_status_line_does_not_hide_another_one() {
        let home = new_home();
        let project = home.path().join("project");
        fs::create_dir_all(project.join(".claude")).unwrap();
        let line = json!({"statusLine":{"type":"command","command":"echo mine"}}).to_string();
        let install = || {
            let mut command = isolated(support::gentrail_bin(), home.path());
            command.current_dir(&project).args(INSTALL);
            command.args(["--scope", "dir"]);
            run(command, b"")
        };
        for path in [
            settings_path(home.path()),
            project.join(".claude/settings.json"),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &line).unwrap();
            let output = install();
            assert_eq!(output.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&output.stderr).contains("would hide"));
            fs::remove_file(path).unwrap();
        }
        assert!(install().status.success());
        let local = fs::read_to_string(project.join(".claude/settings.local.json")).unwrap();
        assert!(local.contains("gentrail-status-line-v1"));
        assert!(!settings_path(home.path()).exists());
    }

    #[test]
    fn the_folder_that_claude_code_uses_is_changed() {
        let home = new_home();
        let custom = home.path().join("custom");
        fs::create_dir(&custom).unwrap();
        for arguments in [INSTALL, REMOVE] {
            let mut command = isolated(support::gentrail_bin(), home.path());
            command.env("CLAUDE_CONFIG_DIR", &custom).args(arguments);
            assert!(run(command, b"").status.success());
            assert_eq!(custom.join("settings.json").exists(), arguments == INSTALL);
            assert!(!settings_path(home.path()).exists());
        }
    }

    #[test]
    fn nothing_else_installs_the_status_line() {
        let server = Server::start(Reply::Status(204));
        let home = new_home();
        server.connect(home.path(), Agent::Claude);
        write_settings(home.path(), "{}");
        text(home.path(), &["hooks", "install", "--agent", "claude"]);
        assert_eq!(settings(home.path()).get("statusLine"), None);
        assert!(settings(home.path()).get("hooks").is_some());
        // Both are in one file, and each leaves the other alone.
        text(home.path(), &INSTALL);
        text(home.path(), &["hooks", "remove", "--agent", "claude"]);
        assert!(settings(home.path()).get("statusLine").is_some());
        text(home.path(), &REMOVE);
        assert_eq!(settings(home.path()), json!({}));
    }

    #[test]
    fn a_scan_shows_the_limits_of_both_agents() {
        let home = new_home();
        text(home.path(), &INSTALL);
        let scan = |extra: &[&str]| -> Value {
            let arguments = [&["scan", "--json"], extra].concat();
            serde_json::from_str(&text(home.path(), &arguments)).unwrap()
        };
        assert_eq!(scan(&[])["usage"]["plan_limits"], Value::Null);
        show(
            home.path(),
            status("a", json!(42.5), json!(12)).to_string().as_bytes(),
        );
        let now: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
        let time = (now - chrono::Duration::hours(1)).to_rfc3339();
        let record = json!({"timestamp":time,"type":"event_msg","payload":{"type":"token_count",
            "info":null,"rate_limits":{"limit_id":"codex","plan_type":"pro",
                "primary":{"used_percent":7,"window_minutes":300,
                    "resets_at":now.timestamp() + 60}}}});
        let path = home.path().join(".codex/sessions/2026/12/26/rollout.jsonl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let prompt = json!({"timestamp":time,"type":"event_msg","payload":{"type":"user_message"}});
        fs::write(path, format!("{prompt}\n{record}\n")).unwrap();
        // Also right after the status line got them.
        let limits = scan(&[])["usage"]["plan_limits"].take();
        assert_eq!(limits.as_array().unwrap().len(), 2, "{limits}");
        assert_eq!(
            (&limits[0]["agent"], &limits[0]["plan"]),
            (&json!("codex"), &json!("pro"))
        );
        let mut claude = limits[1].clone();
        assert!(claude["recorded_at"].take().is_string());
        assert_eq!(
            claude,
            json!({"agent":"claude","plan":null,"limit":null,"recorded_at":null,"windows":[
                {"window_minutes":300,"used_percent":42.5,"resets_at":"2030-03-17T17:46:40Z"},
                {"window_minutes":10_080,"used_percent":12.0,
                    "resets_at":"2030-03-23T12:40:00Z"}]})
        );
        assert_eq!(scan(&["--recommendations"])["usage"]["plan_limits"], limits);
        assert_eq!(
            scan(&["--agent", "claude"])["usage"]["plan_limits"][0],
            limits[1]
        );
        let codex = scan(&["--agent", "codex"])["usage"]["plan_limits"].take();
        assert_eq!(codex.as_array().unwrap().len(), 1);
        // An earlier window ends before the limits were recorded.
        let earlier = scan(&["--as-of", "2026-01-31T00:00:00Z"]);
        assert_eq!(earlier["usage"]["plan_limits"], Value::Null);
    }
}
