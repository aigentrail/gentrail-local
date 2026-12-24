#![allow(clippy::unwrap_used)]

use gentrail_local::{analysis, report::Report, scan, scope::Scope};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

const END: &str = "2026-02-01T00:00:00Z";

fn write(home: &Path, relative: &str, records: &[Value]) {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    for record in records {
        writeln!(file, "{record}").unwrap();
    }
}

fn claude_turn(at: &str, id: &str, model: &str, usage: Option<Value>) -> [Value; 2] {
    let mut message = json!({"role":"assistant","id":format!("msg-{id}"),"model":model,
        "content":[{"type":"tool_use","id":format!("call-{id}"),"name":"Read","input":{}}]});
    if let Some(usage) = usage {
        message["usage"] = usage;
    }
    [
        json!({"type":"user","cwd":"/work/shop","timestamp":at,
            "message":{"role":"user","content":"synthetic request"}}),
        json!({"type":"assistant","cwd":"/work/shop","timestamp":at,"message":message}),
    ]
}

/// Every way to scan the same files must give the same totals.
fn scan_all_ways(home: &Path, end: &str) -> Report {
    let end = end.parse().unwrap();
    let direct = scan::scan_scoped(home, end, &Scope::User).unwrap();
    let tools = |report: &Report| {
        [&report.claude, &report.codex, &report.omp, &report.agy].map(|counts| {
            let calls = counts
                .tool_stats
                .iter()
                .map(|(name, s)| (name.clone(), s.calls));
            calls.collect::<BTreeMap<_, _>>()
        })
    };
    for (name, report) in [
        ("cached", scan::scan_cached(home, end, &Scope::User)),
        ("cached again", scan::scan_cached(home, end, &Scope::User)),
        (
            "analysis",
            analysis::scan(home, end, &Scope::User).map(|analysis| analysis.report),
        ),
    ] {
        let report = report.unwrap();
        assert_eq!(report.projects, direct.projects, "{name}");
        assert_eq!(tools(&report), tools(&direct), "{name}");
    }
    direct
}

#[test]
fn cached_scans_keep_project_totals_for_the_window() {
    let home = tempfile::tempdir().unwrap();
    let usage = || Some(json!({"input_tokens":1000,"output_tokens":100}));
    let session = ".claude/projects/shop/session.jsonl";
    let model = "claude-sonnet-4-6";
    // One session starts before the window. Another ends before it.
    for (index, day) in ["2025-12-20", "2026-01-10"].into_iter().enumerate() {
        let at = format!("{day}T10:00:00Z");
        write(
            home.path(),
            session,
            &claude_turn(&at, &index.to_string(), model, usage()),
        );
    }
    let old = claude_turn("2025-12-01T10:00:00Z", "old", model, usage());
    write(home.path(), ".claude/projects/shop/old.jsonl", &old);
    write(
        home.path(),
        ".codex/sessions/2026/01/rollout-api.jsonl",
        &[
            json!({"timestamp":"2026-01-12T10:00:00Z","type":"session_meta",
                "payload":{"id":"api","cwd":"/work/api"}}),
            json!({"timestamp":"2026-01-12T10:00:01Z","type":"response_item",
                "payload":{"type":"function_call","name":"shell","call_id":"1","arguments":"{}"}}),
        ],
    );

    let report = scan_all_ways(home.path(), END);
    let names: Vec<_> = report.projects.keys().map(String::as_str).collect();
    assert_eq!(names, ["api", "shop"]);
    let shop = &report.projects["shop"];
    assert_eq!((shop.sessions, shop.tool_calls), (1, 1));
    assert_eq!((shop.input_tokens, shop.output_tokens), (1000, 100));
    assert_eq!(
        report.claude.tool_stats["Read"].calls,
        report.claude.tool_calls
    );

    // The next scan reads only the new part of a file.
    let more = claude_turn("2026-01-11T10:00:00Z", "more", model, usage());
    write(home.path(), session, &more);
    let shop = scan_all_ways(home.path(), END).projects["shop"].clone();
    assert_eq!((shop.sessions, shop.tool_calls), (1, 2));
    assert_eq!((shop.input_tokens, shop.output_tokens), (2000, 200));
}

#[test]
fn antigravity_sessions_follow_the_scan_window() {
    let root = ".gemini/antigravity-cli/conversations";
    for name in ["session.jsonl", "session.db"] {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(root)).unwrap();
        let path = home.path().join(root).join(name);
        if name.ends_with("db") {
            let database = rusqlite::Connection::open(path).unwrap();
            let steps = include_str!("fixtures/agy.sql");
            database.execute_batch(steps).unwrap();
        } else {
            fs::write(path, include_bytes!("fixtures/agy.jsonl")).unwrap();
        }
        let report = scan_all_ways(home.path(), "2026-05-31T00:00:00Z");
        assert_eq!(report.projects["other"].sessions, 1, "{name}");
        let report = scan_all_ways(home.path(), "2026-08-31T00:00:00Z");
        assert!(report.projects.is_empty(), "{name}");
        assert!(report.agy.tool_stats.is_empty(), "{name}");
    }
}
