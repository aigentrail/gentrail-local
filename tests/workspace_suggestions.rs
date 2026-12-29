//! `gentrail recommendations --workspace` lists and shows. It approves nothing,
//! and no other command asks the workspace for its list.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]
mod support;

use gentrail_local::saas::{Connection, WhenUnreachable};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    sync::{Arc, Mutex},
    thread,
};

fn server(list: Value) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let shared = requests.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            shared.lock().unwrap().push(request.trim().to_owned());
            let body = list.to_string();
            let _ = write!(
                reader.into_inner(),
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, requests)
}

/// The key is written into the file, so no test touches a keychain.
fn connect(url: &str, home: &Path) {
    let connection = Connection::new(
        gentrail_local::fix::Agent::Claude,
        url,
        "synthetic-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    let directory = home.join(".gentrail/connections");
    drop(gentrail_local::history::History::open(home).unwrap());
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("claude.json"),
        serde_json::to_vec(&connection).unwrap(),
    )
    .unwrap();
}

fn gentrail(home: &Path, args: &[&str]) -> Output {
    Command::new(support::gentrail_bin())
        .args(args)
        .arg("--home")
        .arg(home)
        .env("HOME", home)
        .env("GENTRAIL_CREDSTORE", "file")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove("PI_CODING_AGENT_DIR")
        .output()
        .unwrap()
}

#[test]
fn the_list_and_the_state_can_be_read_but_nothing_approved() {
    let (url, requests) = server(json!({"schema_version": 1, "suggestions": [{
        "schema_version": 1, "id": "claude-unchanged-retries", "kind": "unchanged-retries",
        "agent": "claude", "scope": "user", "params": {}, "title": "Words from the server",
        "request": {"state": "sent", "at": "2026-12-26T17:00:00Z"},
        "evidence": {"rule_version": 1, "from": "2026-11-26", "to": "2026-12-26", "count": 9,
            "sessions": null, "covers": "all_agents", "reason": "sessions_not_counted"},
        "impact": {"usd_per_month": null, "reason": "cannot_be_priced"},
        "confidence": "high", "reports": []}]}));
    let home = tempfile::tempdir().unwrap();
    connect(&url, home.path());

    for args in [&["scan"][..], &["doctor"], &["recommendations"]] {
        gentrail(home.path(), args);
    }
    assert!(requests.lock().unwrap().is_empty());

    let text = gentrail(home.path(), &["recommendations", "--workspace"]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    for words in [
        "claude-unchanged-retries  Claude Code · Avoid repeating failed commands",
        "Waiting for your review",
        "Your workspace: 9 matches, sessions not counted, 2026-11-26 to 2026-12-26, all agents together",
        "Rule version: 1\n",
        "Confidence: not known on this computer, high in your workspace\n",
        "Impact: Not known: this has no price\n",
    ] {
        assert!(text.contains(words), "{text}");
    }
    assert!(!text.contains("Words from the server"));

    let json = gentrail(home.path(), &["recommendations", "--workspace", "--json"]);
    let value: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["suggestions"][0]["status"], "waiting");
    assert_eq!(value["suggestions"][0]["id"], "claude-unchanged-retries");
    assert_eq!(
        value["suggestions"][0]["rule_version"],
        json!({"this_computer": 1, "workspace": 1})
    );
    assert_eq!(
        value["suggestions"][0]["confidence"],
        json!({"this_computer": null, "workspace": "high"})
    );
    assert_eq!(value["suggestions"][0]["usd_per_month"], Value::Null);

    for flag in ["--approve", "--apply", "--yes"] {
        assert!(
            !gentrail(home.path(), &["recommendations", "--workspace", flag])
                .status
                .success()
        );
    }
    assert!(!home.path().join(".claude/CLAUDE.md").exists());
    // Only lists: a look sends no report.
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|line| line.starts_with("GET /api/v1/agent-suggestions?schema=1 "))
    );
}

const CLAUDE: &str = "claude-unchanged-retries";
const CODEX: &str = "codex-unchanged-retries";

fn asked(ids: &[&str]) -> Value {
    let suggestions: Vec<_> = ids
        .iter()
        .map(|id| {
            json!({"schema_version": 1, "id": id, "kind": "unchanged-retries",
                "agent": id.split('-').next(), "scope": "user", "params": {},
                "request": {"state": "sent", "at": "2026-12-26T17:00:00Z"},
                "evidence": {"rule_version": 1, "from": null, "to": null, "count": null,
                    "sessions": null, "covers": "all_agents", "reason": "no_report"},
                "impact": {"usd_per_month": null, "reason": "cannot_be_priced"},
                "confidence": null, "reports": []})
        })
        .collect();
    json!({"schema_version": 1, "suggestions": suggestions})
}

/// The same command fails this often. A line of `between` follows each failure.
fn claude_session(name: &str, failures: u32, labels: bool, between: &str) -> String {
    let mut text = String::new();
    let mut add = |second: u32, role: &str, content: Value| {
        let record = json!({"type": role, "sessionId": name, "uuid": format!("{name}-{second}"),
            "timestamp": format!("2026-12-20T10:00:{second:02}Z"),
            "message": {"role": role, "content": content}});
        text.push_str(&format!("{record}\n"));
        if role == "user" {
            text.push_str(between);
        }
    };
    add(0, "user", json!("Build it"));
    for call in 0..failures {
        let id = format!("{name}-call-{call}");
        let mut input = json!({"command": "make app"});
        if labels {
            input["description"] = format!("Build the app, try {call}").into();
        }
        let ask = json!([{"type": "tool_use", "id": id, "name": "Bash", "input": input}]);
        add(2 * call + 1, "assistant", ask);
        let result = json!([{"type": "tool_result", "tool_use_id": id, "is_error": true,
            "content": "Exit code 2"}]);
        add(2 * call + 2, "user", result);
    }
    text
}

fn write_session(home: &Path, path: &str, text: &str) {
    let path = home.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn scan(home: &Path, agent: &str, day: u32) -> Value {
    let end = format!("2026-12-{day}T00:00:00Z");
    let mut args = vec!["scan", "--json", "--recommendations", "--reviewer", "none"];
    args.extend(["--agent", agent, "--as-of", &end]);
    let output = gentrail(home, &args);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

/// What the program says that this computer counted.
fn here(home: &Path, id: &str) -> String {
    let output = gentrail(home, &["recommendations", "--workspace", "--json"]);
    let list: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = list["suggestions"].as_array().unwrap();
    let row = rows.iter().find(|row| row["id"] == id).unwrap();
    row["this_computer"].as_str().unwrap().to_owned()
}

const TITLE: &str = "{\"type\":\"summary\",\"summary\":\"Build\",\"leafUuid\":\"x\"}\n";

// Regression: A line without a date that Claude Code writes for itself, or another
// description of the same command, ended a run of failures. The suggestion then
// counted nothing although the same scan counted the loops.
#[test]
fn loops_count_with_notes_and_other_descriptions_between_the_failures() {
    let (url, _) = server(asked(&[CLAUDE]));
    for (labels, between) in [(false, ""), (false, TITLE), (true, ""), (true, TITLE)] {
        let home = tempfile::tempdir().unwrap();
        connect(&url, home.path());
        for name in ["one", "two"] {
            let path = format!(".claude/projects/app/{name}.jsonl");
            // Two scans, so that the second one starts inside the loop.
            write_session(
                home.path(),
                &path,
                &claude_session(name, 2, labels, between),
            );
        }
        scan(home.path(), "all", 27);
        assert!(here(home.path(), CLAUDE).starts_with("0 matches"));
        for name in ["one", "two"] {
            let path = format!(".claude/projects/app/{name}.jsonl");
            let all = claude_session(name, 3, labels, between);
            let old = fs::read_to_string(home.path().join(&path)).unwrap();
            let added = all.strip_prefix(&old).unwrap();
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(home.path().join(&path))
                .unwrap();
            file.write_all(added.as_bytes()).unwrap();
        }
        let report = scan(home.path(), "all", 28);
        assert_eq!(report["claude"]["retry_loops"], 2, "{labels} {between}");
        assert_eq!(report["coverage"]["undated_records"], 0);
        assert_eq!(report["recommendations"][0]["id"], CLAUDE);
        assert_eq!(report["recommendations"][0]["count"], 2);
        assert_eq!(
            here(home.path(), CLAUDE),
            "2 matches in 2 sessions, 2026-11-28 to 2026-12-28, this agent only"
        );
    }
}

// Regression: A scan of another agent, or a gap in its files, made the number of
// this agent unknown.
#[test]
fn a_count_depends_only_on_the_files_and_scans_of_its_agent() {
    let (url, _) = server(asked(&[CLAUDE, CODEX]));
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    connect(&url, home);
    assert_eq!(here(home, CLAUDE), "Not known yet: run a new scan");
    write_session(
        home,
        ".claude/projects/app/one.jsonl",
        &claude_session("one", 3, false, ""),
    );
    scan(home, "all", 26);
    let first = "1 match in 1 session, 2026-11-26 to 2026-12-26, this agent only";
    assert_eq!(here(home, CLAUDE), first);
    assert_eq!(
        here(home, CODEX),
        "Not known: the scan found no sessions, 2026-11-26 to 2026-12-26"
    );

    let codex = ".codex/sessions/2026/12/20/rollout-x.jsonl";
    let message = json!({"timestamp": "2026-12-20T10:00:00Z", "type": "event_msg",
        "payload": {"type": "user_message", "message": "Build it"}});
    write_session(home, codex, &format!("{message}\n{{broken\n"));
    scan(home, "codex", 27);
    // The number stays, with the dates of its own scan.
    assert_eq!(here(home, CLAUDE), first);
    let unknown = "Not known: no match found, but some records could not be checked, \
                   2026-11-27 to 2026-12-27";
    assert_eq!(here(home, CODEX), unknown);

    // Claude Code was read completely, so a zero is a zero.
    write_session(
        home,
        ".claude/projects/app/one.jsonl",
        &claude_session("one", 2, false, ""),
    );
    scan(home, "all", 28);
    assert_eq!(
        here(home, CLAUDE),
        "0 matches in 0 sessions, 2026-11-28 to 2026-12-28, this agent only"
    );
}

// Regression: The table of a scan and the suggestion had two counters. A line that
// can't be read or has no date, or a request that another session has too, ended
// only the count of the suggestion. A plain scan didn't store its numbers at all.
#[test]
fn every_scan_gives_the_suggestion_the_loops_of_its_table() {
    let (url, _) = server(asked(&[CLAUDE]));
    let other = "{\"type\":\"user\",\"uuid\":\"00000000-0000-4000-8000-000000000001\",\
                 \"sessionId\":\"other\",\"timestamp\":\"2026-12-20T09:00:00Z\",\
                 \"message\":{\"role\":\"user\",\"content\":\"Build it\"}}\n";
    for between in [
        "{broken\n",
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Go on\"}}\n",
        "{\"type\":\"attachment\",\"attachment\":{}}\n",
        "{\"type\":\"system\"}\n",
        "{\"type\":\"queue-operation\"}\n",
        other,
    ] {
        let home = tempfile::tempdir().unwrap();
        connect(&url, home.path());
        write_session(home.path(), ".claude/projects/app/first.jsonl", other);
        for name in ["one", "two"] {
            let path = format!(".claude/projects/app/{name}.jsonl");
            let text = claude_session(name, 3, false, between);
            write_session(home.path(), &path, &text);
        }
        let args = ["scan", "--json", "--as-of", "2026-12-28T00:00:00Z"];
        let output = gentrail(home.path(), &args);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["claude"]["retry_loops"], 2, "{between}");
        assert_eq!(
            here(home.path(), CLAUDE),
            "2 matches in 2 sessions, 2026-11-28 to 2026-12-28, this agent only",
            "{between}"
        );
    }
}

// Regression: A script that needs only the counts must get them, whatever the state
// of the suggestions is, and a future date must not keep out later scans.
#[test]
fn plain_json_counts_do_not_depend_on_the_state_of_the_suggestions() {
    let (url, _) = server(asked(&[CLAUDE]));
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    connect(&url, home);
    for name in ["one", "two"] {
        let path = format!(".claude/projects/app/{name}.jsonl");
        write_session(home, &path, &claude_session(name, 3, false, ""));
    }
    scan(home, "all", 28);
    let before = here(home, CLAUDE);
    assert!(before.starts_with("2 matches "));
    let json = |end: &str| {
        let output = gentrail(home, &["scan", "--json", "--as-of", end]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        (report, String::from_utf8(output.stderr).unwrap())
    };
    json("2099-01-01T00:00:00Z");
    assert_eq!(here(home, CLAUDE), before);

    let changed = rusqlite::Connection::open(home.join(".gentrail/history.db"))
        .unwrap()
        .execute("UPDATE recommendation_state SET evidence='{'", [])
        .unwrap();
    assert!(changed > 0);
    let (report, warning) = json("2026-12-28T00:00:00Z");
    assert_eq!(report["claude"]["retry_loops"], 2);
    assert!(
        warning.contains("not all numbers could be stored"),
        "{warning}"
    );
}
