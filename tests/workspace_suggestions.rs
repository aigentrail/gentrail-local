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
    ] {
        assert!(text.contains(words), "{text}");
    }
    assert!(!text.contains("Words from the server"));

    let json = gentrail(home.path(), &["recommendations", "--workspace", "--json"]);
    let value: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["suggestions"][0]["status"], "waiting");
    assert_eq!(value["suggestions"][0]["id"], "claude-unchanged-retries");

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
