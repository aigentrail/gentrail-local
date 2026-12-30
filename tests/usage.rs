#![allow(clippy::unwrap_used)]

use gentrail_local::{
    report::{ProjectMetrics, Report},
    saas::{Connection, WhenUnreachable, build_otlp_payload},
    scan,
    scope::Scope,
};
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
            scan::analyze(home, end, &Scope::User).map(|analysis| analysis.report),
        ),
    ] {
        let report = report.unwrap();
        assert_eq!(report.projects, direct.projects, "{name}");
        assert_eq!(tools(&report), tools(&direct), "{name}");
    }
    // The projects and the agents describe the same calls.
    let agents = direct.totals();
    let sum = |count: fn(&ProjectMetrics) -> u64| direct.projects.values().map(count).sum::<u64>();
    assert_eq!(sum(|project| project.tool_calls), agents.tool_calls);
    assert_eq!(
        sum(|project| project.failed_tool_calls),
        agents.failed_tool_calls
    );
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

#[test]
fn a_call_that_antigravity_proposes_and_then_runs_counts_once() {
    let home = tempfile::tempdir().unwrap();
    let step = |second: u32, kind: &str, body: Value| {
        let mut step = body;
        step["type"] = json!(kind);
        step["status"] = json!("DONE");
        step["metadata"]["createdAt"] = json!(format!("2026-01-10T10:00:{second:02}Z"));
        step
    };
    // 25 calls, each in a proposal and in the step that ran it.
    let calls: Vec<_> = (0..25)
        .map(|index| {
            let (name, input) = match index {
                0 => ("invoke_subagent", json!({"task": "Check the build"})),
                1 => (
                    "run_command",
                    json!({"command": "grep jane@example.com list.csv"}),
                ),
                _ => ("run_command", json!({"command": format!("echo {index}")})),
            };
            json!({"id": format!("call-{index}"), "name": name, "argumentsJson": input.to_string()})
        })
        .collect();
    let mut steps = vec![
        step(0, "USER_INPUT", json!({"userInput": {"query": "Check it"}})),
        step(
            1,
            "PLANNER_RESPONSE",
            json!({"plannerResponse": {"response": "Checking", "toolCalls": calls}}),
        ),
    ];
    for (second, call) in (2..).zip(&calls) {
        steps.push(step(
            second,
            "GENERIC",
            json!({"metadata": {"toolCall": call}, "generic": {"result": {"result": "done"}}}),
        ));
    }
    write(
        home.path(),
        ".gemini/antigravity-cli/conversations/session.jsonl",
        &steps,
    );

    let report = scan_all_ways(home.path(), END);
    let project = &report.projects["other"];
    assert_eq!((project.tool_calls, report.agy.tool_calls), (25, 25));
    assert_eq!(project.sub_agents, 1);
    assert_eq!(report.agy.tool_call_pii_inputs, 1);
    assert_eq!(report.agy.turns_with_fifty_plus_calls, 0);
    let by_tool = report.agy.tool_stats.values().map(|tool| tool.calls);
    assert_eq!(by_tool.sum::<u64>(), 25);
}

fn omp(second: u32, id: &str, record: Value) -> Value {
    let mut record = record;
    record["id"] = json!(id);
    record["timestamp"] = json!(format!("2026-01-10T10:00:{second:02}Z"));
    record
}

fn omp_answer(second: u32, id: &str, model: &str, usage: Value) -> Value {
    let message = json!({"role":"assistant","model":model,"content":[],"usage":usage});
    omp(second, id, json!({"type":"message","message":message}))
}

fn codex(at: &str, kind: &str, payload: Value) -> Value {
    json!({"timestamp":at,"type":kind,"payload":payload})
}

/// Codex counts cached reads as input.
fn codex_count(at: &str, total: [u64; 3], last: Option<[u64; 3]>) -> Value {
    let counts = |[input, cached, output]: [u64; 3]| {
        json!({"input_tokens":input,"cached_input_tokens":cached,
            "output_tokens":output,"total_tokens":input + output})
    };
    let info = json!({"total_token_usage":counts(total),"last_token_usage":last.map(counts)});
    codex(at, "event_msg", json!({"type":"token_count","info":info}))
}

/// The usage of one response, which Codex writes when the response ends.
fn codex_record(second: u32, turn: &str, id: &str, [input, cached, output]: [u64; 3]) -> Value {
    let usage = json!({"input_tokens":input,"cached_input_tokens":cached,
        "cache_write_input_tokens":0,"output_tokens":output,"reasoning_output_tokens":0,
        "total_tokens":input + output});
    let payload = json!({"thread_id":"thread","turn_id":turn,"session_id":"thread",
        "root_turn_id":turn,"response_id":id,"usage":usage,"turn_token_usage":usage,
        "thread_token_usage":usage});
    codex(&codex_time(second), "token_usage_record", payload)
}

fn codex_time(second: u32) -> String {
    format!("2026-01-10T10:{:02}:{:02}Z", second / 60, second % 60)
}

fn codex_turn(second: u32, turn: &str) -> [Value; 2] {
    let at = codex_time(second);
    [
        codex(
            &at,
            "event_msg",
            json!({"type":"task_started","turn_id":turn}),
        ),
        codex(
            &at,
            "turn_context",
            json!({"turn_id":turn,"model":"gpt-5.4"}),
        ),
    ]
}

// Regression: only the `token_count` event of a response counted. Codex writes none for
// a remote compaction or an interrupted call, so their tokens were missing.
#[test]
fn a_codex_response_counts_once_from_its_record_or_its_event() {
    const PATH: &str = ".codex/sessions/2026/01/rollout-shop.jsonl";
    // Together 1100, 220 and 30,300 tokens.
    let (a, b, big) = ([1000, 400, 100], [200, 0, 20], [30_000, 9000, 300]);
    let sum = |all: &[[u64; 3]]| {
        all.iter().fold([0; 3], |total: [u64; 3], one| {
            std::array::from_fn(|index| total[index] + one[index])
        })
    };
    let record = codex_record;
    let event = |second: u32, all: &[[u64; 3]]| {
        codex_count(&codex_time(second), sum(all), all.last().copied())
    };
    let end = |second: u32, kind: &str, turn: &str| {
        let payload = json!({"type":kind,"turn_id":turn});
        codex(&codex_time(second), "event_msg", payload)
    };
    let one = codex_turn(0, "one");
    let two = codex_turn(20, "two");
    let model = |mut record: Value, model: &str| {
        record["payload"]["model"] = json!(model);
        record
    };
    // After a compaction, Codex estimates the context and leaves the total as it was.
    let estimate = json!({"type":"token_count","info":{
        "total_token_usage":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":100,"total_tokens":1100},
        "last_token_usage":{"input_tokens":0,"cached_input_tokens":0,"output_tokens":0,"total_tokens":9000}}});
    let estimate = codex(&codex_time(5), "event_msg", estimate);
    // An incomplete response raises the total, but the last usage stays the earlier one.
    let incomplete = codex_count(&codex_time(5), sum(&[a, b]), Some(a));
    let cases: Vec<(&str, Vec<Value>, u64)> = vec![
        (
            "both lines",
            vec![record(1, "one", "r1", a), event(2, &[a])],
            1100,
        ),
        ("only the record", vec![record(1, "one", "r1", a)], 1100),
        ("only the event", vec![event(2, &[a])], 1100),
        (
            "a repeated record and a repeated event",
            vec![
                record(1, "one", "r1", a),
                record(1, "one", "r1", a),
                event(2, &[a]),
                event(3, &[a]),
                record(4, "one", "r1", a),
            ],
            1100,
        ),
        (
            "two responses with the same numbers",
            vec![
                record(1, "one", "r1", a),
                event(2, &[a]),
                record(3, "one", "r2", a),
                event(4, &[a, a]),
            ],
            2200,
        ),
        (
            "a remote compaction",
            vec![
                record(1, "one", "r1", a),
                event(2, &[a]),
                record(3, "one", "r2", big),
                estimate,
                record(6, "one", "r3", b),
                event(7, &[a, b]),
            ],
            31_620,
        ),
        (
            "an interrupted call",
            [
                vec![record(1, "one", "r1", a), end(2, "turn_aborted", "one")],
                two.to_vec(),
                vec![record(21, "two", "r2", b), event(22, &[a, b])],
            ]
            .concat(),
            1320,
        ),
        (
            "an interrupted call whose event comes in a later turn",
            [
                vec![
                    record(1, "one", "r1", a),
                    event(2, &[a]),
                    record(3, "one", "r2", b),
                    end(4, "turn_aborted", "one"),
                ],
                two.to_vec(),
                vec![
                    event(21, &[a, b]),
                    record(22, "two", "r3", big),
                    event(23, &[a, b, big]),
                ],
            ]
            .concat(),
            31_620,
        ),
        (
            "an interrupted call, then an older version",
            [
                vec![record(1, "one", "r1", a), end(2, "turn_aborted", "one")],
                two.to_vec(),
                vec![event(21, &[b])],
            ]
            .concat(),
            1320,
        ),
        (
            "a killed session that an older version goes on with",
            [
                vec![record(1, "one", "r1", a)],
                two.to_vec(),
                vec![event(22, &[a])],
            ]
            .concat(),
            2200,
        ),
        (
            "an older version, then a newer one",
            [
                vec![event(1, &[a]), end(2, "task_complete", "one")],
                two.to_vec(),
                vec![record(21, "two", "r2", b), event(22, &[a, b])],
            ]
            .concat(),
            1320,
        ),
        (
            "one record of a turn is missing",
            vec![
                record(1, "one", "r1", a),
                event(2, &[a]),
                event(3, &[a, b]),
                record(4, "one", "r3", big),
                event(5, &[a, b, big]),
            ],
            31_620,
        ),
        (
            "an event of another response after a record without one",
            vec![
                event(1, &[a]),
                record(2, "one", "r2", big),
                event(3, &[a, b]),
            ],
            31_620,
        ),
        (
            "an incomplete response",
            vec![
                record(1, "one", "r1", a),
                event(2, &[a]),
                record(3, "one", "r2", b),
                incomplete,
            ],
            1320,
        ),
        (
            "a record that names its model",
            vec![model(record(1, "one", "r1", a), "gpt-5.5"), event(2, &[a])],
            1100,
        ),
        (
            "a record without tokens",
            vec![record(1, "one", "r0", [0; 3]), event(2, &[a])],
            1100,
        ),
    ];
    for (name, lines, tokens) in cases {
        let records = [one.to_vec(), lines].concat();
        let home = tempfile::tempdir().unwrap();
        write(home.path(), PATH, &records);
        let usage = scan_all_ways(home.path(), END).usage_json();
        assert_eq!(usage["tokens"], tokens, "{name}: {usage}");
        assert_eq!(usage["tokens_complete"], true, "{name}: {usage}");

        // A scan can come between any two lines.
        let home = tempfile::tempdir().unwrap();
        for line in &records {
            write(home.path(), PATH, std::slice::from_ref(line));
            scan::scan_cached(home.path(), END.parse().unwrap(), &Scope::User).unwrap();
        }
        let usage = scan_all_ways(home.path(), END).usage_json();
        assert_eq!(
            usage["tokens"], tokens,
            "{name}, one line at a time: {usage}"
        );
    }
}

// Regression: the event counted again if the line between it and its record was too long
// to read.
#[test]
fn an_unreadable_line_between_the_record_and_its_event_changes_nothing() {
    const PATH: &str = ".codex/sessions/2026/01/rollout-shop.jsonl";
    let a = [1000, 400, 100];
    let home = tempfile::tempdir().unwrap();
    write(home.path(), PATH, &codex_turn(0, "one"));
    write(home.path(), PATH, &[codex_record(1, "one", "r1", a)]);
    let output = "x".repeat(17 * 1024 * 1024);
    let long = codex(
        &codex_time(2),
        "response_item",
        json!({"type":"function_call_output","call_id":"c","output":output}),
    );
    write(
        home.path(),
        PATH,
        &[long, codex_count(&codex_time(3), a, Some(a))],
    );
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage["tokens"], 1100, "{usage}");
}

// Regression: a repeated record has the same response ID. The latest 1024 IDs are kept.
#[test]
fn a_repeated_codex_record_is_known_for_1024_responses() {
    const PATH: &str = ".codex/sessions/2026/01/rollout-shop.jsonl";
    for (others, tokens) in [(1023, 1024 * 2), (1024, 1026 * 2)] {
        let home = tempfile::tempdir().unwrap();
        let mut records = codex_turn(0, "one").to_vec();
        records.push(codex_record(1, "one", "first", [1, 0, 1]));
        for n in 0..others {
            records.push(codex_record(2, "one", &format!("r{n}"), [1, 0, 1]));
        }
        records.push(codex_record(3, "one", "first", [1, 0, 1]));
        write(home.path(), PATH, &records);
        let report = scan::scan_scoped(home.path(), END.parse().unwrap(), &Scope::User).unwrap();
        assert_eq!(report.usage_json()["tokens"], tokens, "{others} between");
    }
}

// Regression: a fork copies the records with new times, and each copy counted.
#[test]
fn a_codex_record_in_a_fork_counts_once() {
    let (a, big) = ([1000, 400, 100], [30_000, 9000, 300]);
    let copied = |start: u32| {
        [
            codex_turn(start, "019b0000-0000-7000-8000-000000000001").to_vec(),
            vec![
                codex_record(start + 1, "019b0000-0000-7000-8000-000000000001", "r1", a),
                codex_count(&codex_time(start + 2), a, Some(a)),
                codex_record(start + 3, "019b0000-0000-7000-8000-000000000001", "r2", big),
            ],
        ]
        .concat()
    };
    let meta = |second: u32, id: &str, from: Option<&str>| {
        let payload = json!({"id":id,"cwd":"/work/shop","forked_from_id":from});
        codex(&codex_time(second), "session_meta", payload)
    };
    let home = tempfile::tempdir().unwrap();
    let main = "019b0000-0000-7000-8000-00000000000a";
    let fork = "019b0000-0000-7000-8000-00000000000b";
    let path = |id: &str| format!(".codex/sessions/2026/01/rollout-{id}.jsonl");
    write(home.path(), &path(main), &[meta(0, main, None)]);
    write(home.path(), &path(main), &copied(1));
    write(
        home.path(),
        &path(fork),
        &[meta(100, fork, Some(main)), meta(100, main, None)],
    );
    write(home.path(), &path(fork), &copied(101));
    let own = "019b0000-0000-7000-8000-000000000002";
    write(home.path(), &path(fork), &codex_turn(110, own));
    let b = [200, 0, 20];
    write(home.path(), &path(fork), &[codex_record(111, own, "r3", b)]);
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage["tokens"], 1100 + 30_300 + 220, "{usage}");
}

#[test]
fn totals_match_the_source_records() {
    const CLAUDE: &str = ".claude/projects/shop/session.jsonl";
    const CODEX: &str = ".codex/sessions/2026/01/rollout-api.jsonl";
    const OMP: &str = ".omp/agent/sessions/shop/session.jsonl";
    let day = "2026-01-10T10:00:00Z";
    let sonnet = "claude-sonnet-4-6";
    let claude = |id, output| {
        let usage = json!({"input_tokens":1000,"output_tokens":output,
            "cache_read_input_tokens":8000,"cache_creation_input_tokens":2000,
            "cache_creation":{"ephemeral_1h_input_tokens":2000}});
        claude_turn(day, id, sonnet, Some(usage)).to_vec()
    };
    let cases: [(&str, &str, Vec<Value>, [Value; 3]); 9] = [
        (
            // Claude repeats a response for each block. One-hour cache writes cost
            // twice the input price.
            "streamed response",
            CLAUDE,
            [claude("1", 1), claude("1", 100)].concat(),
            [json!(11_100), json!(0.0189), json!(true)],
        ),
        (
            // The first count is before the window. The last one has no delta.
            "running totals",
            CODEX,
            vec![
                codex(
                    "2025-12-01T10:00:00Z",
                    "turn_context",
                    json!({"model":"gpt-5.4"}),
                ),
                codex_count("2025-12-01T10:00:01Z", [900, 0, 90], Some([900, 0, 90])),
                codex(
                    day,
                    "event_msg",
                    json!({"type":"user_message","message":"hi"}),
                ),
                codex_count(day, [5900, 4000, 340], Some([5000, 4000, 250])),
                codex_count(day, [5900, 4000, 340], Some([5000, 4000, 250])),
                codex_count(day, [12_900, 10_000, 740], None),
            ],
            [json!(12_650), json!(0.01725), json!(true)],
        ),
        (
            // A recorded cost wins over the list price, but a recorded zero doesn't.
            // The title is a separate request. The last record repeats an answer.
            "recorded costs",
            OMP,
            vec![
                omp_answer(
                    1,
                    "a",
                    sonnet,
                    json!({"input":2000,"output":500,"cost":{"total":0.02}}),
                ),
                omp_answer(
                    2,
                    "b",
                    "claude-haiku-4-5",
                    json!({"input":3000,"output":100,"cost":{"total":0}}),
                ),
                omp(
                    3,
                    "c",
                    json!({"type":"model_usage","model":"small","usage":{"input":90,"output":10,"cost":{"total":0.001}}}),
                ),
                omp(
                    2,
                    "b",
                    json!({"type":"model_usage","model":"claude-haiku-4-5","usage":{"input":3000,"output":100}}),
                ),
            ],
            [json!(5700), json!(0.0245), json!(true)],
        ),
        (
            "no list price",
            OMP,
            vec![omp_answer(
                1,
                "a",
                "acme-coder-9",
                json!({"input":4000,"output":600,"cost":{"total":0}}),
            )],
            [json!(4600), Value::Null, json!(true)],
        ),
        (
            // The whole name counts, however long the route makes it.
            "routed name",
            OMP,
            vec![omp_answer(
                1,
                "a",
                "bedrock/global.anthropic.claude-haiku-4-5-20251001-v1:0",
                json!({"input":3000,"output":100}),
            )],
            [json!(3100), json!(0.0035), json!(true)],
        ),
        (
            "routed free variant",
            OMP,
            vec![omp_answer(
                1,
                "a",
                "openrouter/deepseek/deepseek-v4-flash-vision-exp:free",
                json!({"input":3000,"output":100}),
            )],
            [json!(3100), Value::Null, json!(true)],
        ),
        (
            "no counts",
            CLAUDE,
            claude_turn(day, "1", sonnet, None).to_vec(),
            [Value::Null, Value::Null, json!(false)],
        ),
        (
            "zero counts",
            OMP,
            vec![omp_answer(
                1,
                "a",
                "local",
                json!({"input":0,"output":0,"cost":{"total":0}}),
            )],
            [Value::Null, Value::Null, json!(false)],
        ),
        (
            "some counts",
            CLAUDE,
            [
                claude("1", 100),
                claude_turn(day, "2", sonnet, None).to_vec(),
            ]
            .concat(),
            [json!(11_100), json!(0.0189), json!(false)],
        ),
    ];
    for (name, path, records, expected) in cases {
        let home = tempfile::tempdir().unwrap();
        write(home.path(), path, &records);
        let usage = scan_all_ways(home.path(), END).usage_json();
        let keys = ["tokens", "estimated_cost_usd", "tokens_complete"];
        assert_eq!(
            keys.map(|key| usage[key].clone()),
            expected,
            "{name}: {usage}"
        );
        // Every total that is missing or a minimum has a reason.
        let complete = usage["cost_complete"] == true;
        assert_eq!(
            usage["notes"].as_array().unwrap().is_empty(),
            complete,
            "{name}"
        );
    }
}

// Regression: One call with more than 100,000 prompt tokens had the short price.
#[test]
fn long_prompts_of_haiku_have_their_own_price_in_every_agent() {
    let haiku = "claude-haiku-5-5";
    let day = "2026-01-10T10:00:00Z";
    let claude = |tokens: u64, id: &str| {
        let usage = json!({"input_tokens":tokens - 80_000,"cache_read_input_tokens":60_000,
            "cache_creation_input_tokens":20_000,"output_tokens":1000});
        claude_turn(day, id, haiku, Some(usage)).to_vec()
    };
    let native = |tokens: u64, second: u32, id: &str| {
        let usage = json!({"input":tokens - 80_000,"cacheRead":60_000,"cacheWrite":20_000,
            "output":1000});
        omp_answer(second, id, haiku, usage)
    };
    let context = || codex(day, "turn_context", json!({"model":haiku}));
    let count = |total, last| codex_count("2026-01-10T10:00:01Z", total, last);
    // 60,000 cached tokens at $0.01 or $0.05, 20,000 written ones at $0.125 or
    // $0.625, the rest at $0.10 or $0.50, and 1000 at $0.50 or $2.50 per 1M.
    let (short, long) = (5_600, 28_001);
    let pi = ".pi/agent/sessions/shop/session.jsonl";
    let omp = ".omp/agent/sessions/shop/session.jsonl";
    let claude_path = ".claude/projects/shop/session.jsonl";
    let codex_path = ".codex/sessions/2026/01/rollout-shop.jsonl";
    let side = |tokens: u64| {
        json!({"type":"model_usage","id":"side","timestamp":day,"purpose":"title","model":haiku,
            "usage":{"input":tokens - 80_000,"cacheRead":60_000,"cacheWrite":20_000,"output":1000}})
    };
    for (name, path, records, micros) in [
        ("claude", claude_path, claude(100_000, "a"), short),
        ("claude", claude_path, claude(100_001, "a"), long),
        // Together over the limit, but each call is below it.
        (
            "claude, two calls",
            claude_path,
            [claude(100_000, "a"), claude(100_000, "b")].concat(),
            2 * short,
        ),
        ("pi", pi, vec![native(100_001, 1, "a")], long),
        ("omp", omp, vec![native(100_001, 1, "a")], long),
        (
            "omp, two calls",
            omp,
            vec![native(100_000, 1, "a"), native(100_000, 2, "b")],
            2 * short,
        ),
        (
            "omp, beside the conversation",
            omp,
            vec![side(100_001)],
            long,
        ),
        // 1000 answer tokens, and 100,001 or 200,000 for the prompt.
        (
            "codex",
            codex_path,
            vec![
                context(),
                count([100_001, 0, 1000], Some([100_001, 0, 1000])),
            ],
            52_501,
        ),
        // A difference between two totals can be more than one call.
        (
            "codex, totals only",
            codex_path,
            vec![
                context(),
                count([1000, 0, 0], Some([1000, 0, 0])),
                count([201_000, 0, 1000], None),
            ],
            100 + 20_500,
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        write(home.path(), path, &records);
        let report = scan_all_ways(home.path(), END);
        let project = report.projects.values().next().unwrap();
        assert_eq!(project.estimated_cost_micros, micros, "{name}");
        let models: Vec<_> = project.models.iter().map(String::as_str).collect();
        assert_eq!(models, [haiku], "{name}");
    }

    // A name with the mark for a long prompt is the same model.
    let home = tempfile::tempdir().unwrap();
    let tagged = json!({"input":10,"output":0});
    let marked = omp_answer(3, "c", "claude-haiku-5-5:long-prompt", tagged);
    let mut answers = [native(100_001, 1, "a"), marked];
    for answer in &mut answers {
        answer["message"]["stopReason"] = json!("stop");
    }
    write(home.path(), omp, &answers);
    let report = scan_all_ways(home.path(), END);
    let project = report.projects.values().next().unwrap();
    assert_eq!(project.estimated_cost_micros, long + 5);
    assert_eq!(project.models.len(), 1);
    assert_eq!(project.call_outcomes.len(), 1);
}

#[test]
fn supporting_requests_are_split_by_purpose_inside_the_totals() {
    let home = tempfile::tempdir().unwrap();
    let path = ".omp/agent/sessions/shop/session.jsonl";
    let support = |at: &str, id: &str, purpose: Value, model: &str, usage: Value| {
        json!({"type":"model_usage","id":id,"timestamp":at,"purpose":purpose,
            "model":model,"usage":usage})
    };
    let paid = |input: u64, usd: f64| json!({"input":input,"output":10,"cost":{"total":usd}});
    let answer = |id: &str| {
        json!({"type":"message","id":id,"timestamp":"2026-01-10T10:00:00Z","message":{
            "role":"assistant","model":"chat","content":[],"usage":paid(990, 0.5)}})
    };
    let day = "2026-01-10T10:00:00Z";
    let old = "2025-12-20T10:00:00Z";
    let records = [
        // Before the report window.
        support(old, "old", json!("title"), "small", paid(5000, 0.9)),
        support(day, "a", json!("title"), "small", paid(90, 0.001)),
        support(day, "b", json!("title"), "small", paid(190, 0.002)),
        support(
            day,
            "c",
            json!("composer-prediction"),
            "small",
            paid(40, 0.004),
        ),
        // No recorded cost and no list price, so the cost is unknown.
        support(
            day,
            "d",
            json!("recap"),
            "acme-9",
            json!({"input":20,"output":5}),
        ),
        // Not a label, so the text stays out of the report.
        support(
            day,
            "e",
            json!("private canary 1"),
            "small",
            paid(10, 0.001),
        ),
        support(day, "f", Value::Null, "small", paid(10, 0.001)),
        // These repeat an answer, before and after it.
        support(day, "g", json!("chat"), "chat", paid(990, 0.5)),
        answer("g"),
        answer("h"),
        support(day, "h", json!("chat"), "chat", paid(990, 0.5)),
    ];
    write(home.path(), path, &records[..5]);
    scan_all_ways(home.path(), END);
    // The next scan reads only the new part of the file.
    write(home.path(), path, &records[5..]);
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage["tokens"], 2415);
    let part = |requests: u64, tokens: u64, usd: Option<f64>, complete: bool| {
        json!({"requests":requests,"tokens":tokens,"estimated_cost_usd":usd,
            "cost_complete":complete})
    };
    let mut expected = part(6, 415, Some(0.009), false);
    expected["by_purpose"] = json!({
        "composer-prediction": part(1, 50, Some(0.004), true),
        "recap": part(1, 25, None, false),
        "title": part(2, 300, Some(0.003), true),
        "unknown": part(2, 40, Some(0.002), true),
    });
    assert_eq!(usage["supporting_requests"], expected);

    // Without such records the part is unknown, not zero.
    let home = tempfile::tempdir().unwrap();
    write(home.path(), path, &[answer("g")]);
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage["supporting_requests"], Value::Null);
}

#[test]
fn failed_model_calls_are_counted_by_model_and_apart_from_the_totals() {
    let call = |second: u32, model: &str, reason: Option<&str>, tokens: u64| {
        let mut record = omp_answer(
            second,
            &format!("call-{second}"),
            model,
            json!({"input":tokens}),
        );
        record["message"]["stopReason"] = json!(reason);
        record
    };
    let support = |second: u32, id: &str, reason: Option<&str>, tokens: u64| {
        let mut record = json!({"type":"model_usage","purpose":"title","model":"neon",
            "usage":{"input":tokens,"output":0}});
        if let Some(reason) = reason {
            record["stopReason"] = json!(reason);
        }
        omp(second, id, record)
    };
    let mut before = call(1, "neon", Some("error"), 0);
    before["timestamp"] = json!("2025-12-20T10:00:00Z");
    let records = [
        omp(
            0,
            "ask",
            json!({"type":"message","message":{"role":"user","content":"synthetic"}}),
        ),
        before,
        call(2, "neon", Some("error"), 0),
        call(3, "neon", Some("stop"), 900),
        call(4, "neon", Some("error"), 100),
        // The user stopped this one before the first token.
        call(5, "neon", Some("aborted"), 0),
        call(6, "chat", Some("toolUse"), 50),
        // Without a reason nobody knows whether it failed.
        call(7, "old", None, 30),
        // Requests beside the conversation count too, but only once each.
        support(8, "title-1", Some("error"), 0),
        support(9, "title-2", Some("stop"), 7),
        support(10, "title-3", Some("aborted"), 0),
        support(11, "title-4", None, 3),
        support(4, "call-4", Some("error"), 100),
        support(12, "call-12", Some("stop"), 5),
        call(12, "neon", Some("stop"), 5),
    ];
    for root in [".omp/agent/sessions/shop", ".pi/agent/sessions/shop"] {
        let home = tempfile::tempdir().unwrap();
        let path = format!("{root}/session.jsonl");
        write(home.path(), &path, &records[..3]);
        scan_all_ways(home.path(), END);
        // The next scan reads only the new part of the file.
        write(home.path(), &path, &records[3..]);
        let report = scan_all_ways(home.path(), END);
        let usage = report.usage_json();
        assert_eq!(
            usage["failed_model_calls"],
            json!({"calls":7,"failed":3,"by_model":{
                "chat":{"calls":1,"failed":0},"neon":{"calls":6,"failed":3}}}),
            "{root}"
        );
        // The totals are the same as without the calls that recorded no tokens.
        assert_eq!(usage["tokens"], 1095);
        assert_eq!(usage["tokens_complete"], true);
    }

    // Claude Code and Codex don't record failed calls, so the count is unknown.
    let home = tempfile::tempdir().unwrap();
    let usage = Some(json!({"input_tokens":1000,"output_tokens":100}));
    let mut turn = claude_turn("2026-01-10T10:00:00Z", "1", "claude-sonnet-4-6", usage);
    turn[1]["message"]["stop_reason"] = json!("end_turn");
    write(home.path(), ".claude/projects/shop/session.jsonl", &turn);
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage.get("failed_model_calls"), Some(&Value::Null));
}

// Regression: a session counted only with a task, a tool call or tokens. A subagent
// has no task of its own, so one whose first model call failed was left out whole.
#[test]
fn a_subagent_that_only_failed_counts_with_its_model_calls() {
    let asked = |id: &str, who: &str| {
        omp(
            0,
            id,
            json!({"type":"message","message":{"role":"user","attribution":who,"content":"synthetic"}}),
        )
    };
    let answer = |second: u32, id: &str, reason: &str, tokens: u64| {
        let mut record = omp_answer(second, id, "neon", json!({"input":tokens}));
        record["message"]["stopReason"] = json!(reason);
        record
    };
    let title = |id: &str| {
        omp(
            1,
            id,
            json!({"type":"model_usage","purpose":"title","model":"neon","stopReason":"stop",
                "usage":{"input":7,"output":0}}),
        )
    };
    let sessions = ".omp/agent/sessions/shop";
    let home = tempfile::tempdir().unwrap();
    for (name, records) in [
        (
            "main.jsonl",
            vec![asked("ask", "user"), answer(1, "one", "stop", 900)],
        ),
        (
            "main/Failed.jsonl",
            vec![asked("work", "agent"), answer(1, "two", "error", 0)],
        ),
        (
            "main/Titled.jsonl",
            vec![asked("more", "agent"), title("title")],
        ),
        // The user stopped it before the first token, so nothing happened in it.
        (
            "main/Stopped.jsonl",
            vec![asked("other", "agent"), answer(1, "three", "aborted", 0)],
        ),
    ] {
        write(home.path(), &format!("{sessions}/{name}"), &records);
    }
    let report = scan_all_ways(home.path(), END);
    let usage = report.usage_json();
    assert_eq!(
        usage["failed_model_calls"],
        json!({"calls":3,"failed":1,"by_model":{"neon":{"calls":3,"failed":1}}})
    );
    assert_eq!(usage["supporting_requests"]["requests"], 1);
    let sessions: u32 = report
        .projects
        .values()
        .map(|project| project.sessions)
        .sum();
    assert_eq!((sessions, report.omp.tasks), (3, 1));
    // A failed call without tokens doesn't make the totals incomplete.
    assert_eq!(
        (&usage["tokens"], &usage["tokens_complete"]),
        (&json!(907), &json!(true))
    );
}

#[test]
fn tool_outputs_are_counted_by_size_and_kind_of_tool() {
    let at = "2026-01-10T10:00:00Z";
    let large = "漢".repeat(20_001);
    let results = [
        ("1", "read", json!(large)),
        (
            "2",
            "read",
            json!([{"type":"text","text":"x".repeat(20_000)}]),
        ),
        ("3", "shell", json!([])),
        // Neither shape says how much text the model got.
        ("4", "read", json!([{"type":"image","data":large}])),
        ("5", "read", json!({"stdout":large})),
    ];
    for root in [
        ".claude/projects/shop",
        ".codex/sessions/2026/01/10",
        ".omp/agent/sessions/shop",
        ".pi/agent/sessions/shop",
    ] {
        let mut records = Vec::new();
        for (id, tool, result) in &results {
            let (call, result) = if root.starts_with(".claude") {
                (
                    json!({"type":"assistant","message":{"role":"assistant","content":[
                        {"type":"tool_use","id":id,"name":tool,"input":{}}]}}),
                    json!({"type":"user","message":{"role":"user","content":[
                        {"type":"tool_result","tool_use_id":id,"content":result}]}}),
                )
            } else if root.starts_with(".codex") {
                (
                    json!({"type":"response_item","payload":{
                        "type":"function_call","call_id":id,"name":tool,"arguments":"{}"}}),
                    json!({"type":"response_item","payload":{
                        "type":"function_call_output","call_id":id,"output":result}}),
                )
            } else {
                (
                    json!({"type":"message","message":{"role":"assistant","content":[
                        {"type":"toolCall","id":id,"name":tool,"arguments":{}}]}}),
                    json!({"type":"message","message":{
                        "role":"toolResult","toolCallId":id,"isError":false,"content":result}}),
                )
            };
            // An agent can record the same result twice.
            records.extend([call, result.clone(), result]);
        }
        for record in &mut records {
            record["timestamp"] = json!(at);
        }
        let home = tempfile::tempdir().unwrap();
        let path = format!("{root}/session.jsonl");
        write(home.path(), &path, &records[..4]);
        scan_all_ways(home.path(), END);
        // The next scan reads only the new part of the file.
        write(home.path(), &path, &records[4..]);
        assert_eq!(
            scan_all_ways(home.path(), END).usage_json()["tool_output_sizes"],
            json!({"outputs":3,"characters":40_001,"over_20000_characters":1,"by_tool":{
                "file_read":{"outputs":2,"characters":40_001,"over_20000_characters":1},
                "shell":{"outputs":1,"characters":0,"over_20000_characters":0}}}),
            "{root}"
        );
    }

    // Without a known size there is no total, not even zero.
    let home = tempfile::tempdir().unwrap();
    let turn = claude_turn(at, "1", "claude-sonnet-4-6", None);
    write(home.path(), ".claude/projects/shop/session.jsonl", &turn);
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage.get("tool_output_sizes"), Some(&Value::Null));
}

#[test]
fn the_newest_codex_plan_limits_are_shown() {
    let seconds = |at: &str| at.parse::<chrono::DateTime<chrono::Utc>>().unwrap();
    let event = |at: &str, info: Value, limits: Value| {
        let payload = json!({"type":"token_count","info":info,"rate_limits":limits});
        codex(at, "event_msg", payload)
    };
    let limits = |plan: &str, used: f64, reset: &str| {
        json!({"limit_id":"codex","plan_type":plan,
            "primary":{"used_percent":used,"window_minutes":10_080,
                "resets_at":seconds(reset).timestamp()},
            "secondary":null,
            "credits":{"has_credits":true,"unlimited":false,"balance":"synthetic-balance"},
            "individual_limit":{"limit":"synthetic-limit","used":"1","remaining_percent":9,
                "resets_at":1}})
    };
    let prompt = |at: &str| codex(at, "event_msg", json!({"type":"user_message"}));
    let count = |at: &str| codex_count(at, [1000, 0, 100], Some([1000, 0, 100]));
    let mut first = count("2026-01-10T10:00:00Z");
    first["payload"]["rate_limits"] = limits("plus", 12.0, "2026-01-17T00:00:00Z");
    let mut repeated = count("2026-01-20T10:00:00Z");
    // The total is the same as before, so only the limits are new.
    repeated["payload"]["rate_limits"] = limits("pro", 101.256, "2026-01-27T00:00:00Z");
    let model = json!({"limit_id":"codex_model","plan_type":"not a label",
        "primary":{"used_percent":0.0},"secondary":{"used_percent":-1.0}});

    let home = tempfile::tempdir().unwrap();
    let path = ".codex/sessions/2026/01/10/rollout-new.jsonl";
    write(home.path(), path, &[prompt("2026-01-10T09:00:00Z"), first]);
    scan_all_ways(home.path(), END);
    write(
        home.path(),
        path,
        &[
            repeated,
            event("2026-01-20T11:00:00Z", Value::Null, model),
            // A copy of an old event, and one after the window.
            event(
                "2026-01-21T10:00:00Z",
                Value::Null,
                limits("plus", 12.0, "2026-01-17T00:00:00Z"),
            ),
            event(
                "2026-02-02T10:00:00Z",
                Value::Null,
                limits("free", 1.0, "2026-02-09T00:00:00Z"),
            ),
        ],
    );
    // The order of the files doesn't matter.
    let older = event(
        "2026-01-19T10:00:00Z",
        Value::Null,
        limits("team", 5.0, "2026-01-26T00:00:00Z"),
    );
    for name in ["rollout-a.jsonl", "rollout-z.jsonl"] {
        let records = [prompt("2026-01-19T09:00:00Z"), older.clone()];
        write(
            home.path(),
            &format!(".codex/sessions/2026/01/10/{name}"),
            &records,
        );
    }
    let report = scan_all_ways(home.path(), END);
    let usage = report.usage_json();
    assert_eq!(
        usage["plan_limits"],
        json!([
            {"agent":"codex","plan":"pro","limit":"codex","recorded_at":"2026-01-20T10:00:00Z",
                "windows":[{"window_minutes":10_080,"used_percent":101.26,
                    "resets_at":"2026-01-27T00:00:00Z"}]},
            {"agent":"codex","plan":null,"limit":"codex_model",
                "recorded_at":"2026-01-20T11:00:00Z",
                "windows":[{"window_minutes":null,"used_percent":0.0,"resets_at":null}]},
        ])
    );
    assert_eq!(usage["tokens"], 1100);
    // Balances stay out, and the `connect` upload has none of this.
    assert!(!usage.to_string().contains("synthetic"));
    let uploaded = serde_json::to_string(&report).unwrap();
    assert!(!uploaded.contains("plan_limits") && !uploaded.contains("codex_model"));

    // Without a record the plan is unknown.
    let home = tempfile::tempdir().unwrap();
    write(home.path(), path, &[count("2026-01-10T10:00:00Z")]);
    let usage = scan_all_ways(home.path(), END).usage_json();
    assert_eq!(usage.get("plan_limits"), Some(&Value::Null));
}

#[test]
fn a_response_split_between_two_scans_counts_once() {
    let home = tempfile::tempdir().unwrap();
    let path = ".claude/projects/shop/session.jsonl";
    let usage = |output| Some(json!({"input_tokens":1000,"output_tokens":output}));
    let turn = |output| {
        claude_turn(
            "2026-01-10T10:00:00Z",
            "1",
            "claude-sonnet-4-6",
            usage(output),
        )
    };
    write(home.path(), path, &turn(1));
    assert_eq!(scan_all_ways(home.path(), END).usage_json()["tokens"], 1001);
    write(home.path(), path, &turn(100)[1..]);
    assert_eq!(scan_all_ways(home.path(), END).usage_json()["tokens"], 1100);
}

#[test]
fn unknown_totals_are_never_reported_as_zero() {
    let home = tempfile::tempdir().unwrap();
    let day = "2026-01-10T10:00:00Z";
    let usage = json!({"input_tokens":4000,"output_tokens":600});
    let known = claude_turn(day, "1", "claude-sonnet-4-6", Some(usage.clone()));
    let mut unpriced = claude_turn(day, "2", "acme-coder-9", Some(usage));
    let mut uncounted = claude_turn(day, "3", "claude-sonnet-4-6", None);
    unpriced[0]["cwd"] = json!("/work/lab");
    uncounted[0]["cwd"] = json!("/work/old");
    for (name, turn) in [
        ("known", known),
        ("unpriced", unpriced),
        ("uncounted", uncounted),
    ] {
        write(
            home.path(),
            &format!(".claude/projects/{name}/session.jsonl"),
            &turn,
        );
    }
    let report = scan_all_ways(home.path(), END);

    let text = report.plain_text(&Scope::User);
    assert!(text.contains("Tokens & spend: 9,200+ tokens"), "{text}");
    assert!(text.contains("spend $0.02+"), "{text}");
    assert!(text.contains("missing in 1 of 3 sessions"), "{text}");
    assert!(
        text.contains("4,600 tokens: no list price for acme-coder-9"),
        "{text}"
    );

    let prompt = gentrail_local::fix::prompt(&report, &Scope::User);
    assert!(
        prompt.contains("- shop: 1 sessions · 1 calls (0 failed) · 4,600 tokens (spend $0.02)")
    );
    assert!(
        prompt.contains("- lab: 1 sessions · 1 calls (0 failed) · 4,600 tokens (spend unknown)")
    );
    assert!(
        prompt.contains("- old: 1 sessions · 1 calls (0 failed) · unknown tokens (spend unknown)")
    );

    let connection = Connection {
        client: "claude".into(),
        agent_id: "synthetic".into(),
        org_id: None,
        endpoint: "http://127.0.0.1:9".into(),
        ingest_endpoint: None,
        api_key: "synthetic".into(),
        when_unreachable: WhenUnreachable::default(),
        approval_wait_seconds: 0,
    };
    let payload = build_otlp_payload(&report, &connection);
    let spans = &payload["resourceSpans"][0]["scopeSpans"][0]["spans"];
    let sent = |project: &str| {
        let name = format!("gentrail.project.{project}");
        let spans = spans.as_array().unwrap();
        let span = spans.iter().find(|span| span["name"] == *name).unwrap();
        let keys = span["attributes"].as_array().unwrap().iter();
        let keys: Vec<_> = keys.map(|item| item["key"].as_str().unwrap()).collect();
        [
            "gen_ai.usage.input_tokens",
            "gentrail.estimated_cost_micros",
        ]
        .map(|key| keys.contains(&key))
    };
    assert_eq!(sent("shop"), [true, true]);
    assert_eq!(sent("lab"), [true, false]);
    assert_eq!(sent("old"), [false, false]);
}

/// A turn with one tool call and its result.
fn finished_turn(second: u32, model: &str, tool: &str, usage: Value, failed: bool) -> Vec<Value> {
    let at = format!("2026-01-10T10:00:{second:02}Z");
    let mut turn = claude_turn(&at, &second.to_string(), model, Some(usage)).to_vec();
    turn[1]["message"]["content"][0]["name"] = json!(tool);
    turn.push(
        json!({"type":"user","cwd":"/work/shop","timestamp":at,"message":{"role":"user",
            "content":[{"type":"tool_result","tool_use_id":format!("call-{second}"),
                "is_error":failed,"content":"synthetic result"}]}}),
    );
    turn
}

/// The amounts of each part of the savings.
fn amounts(usage: &Value) -> Vec<[Value; 8]> {
    let parts = usage["potential_savings_parts"].as_array().unwrap();
    let keys = [
        "id",
        "eligible_cost_usd",
        "rate",
        "before_overlap_usd",
        "already_counted_usd",
        "overlap_usd",
        "net_usd",
        "confidence",
    ];
    let row = |part: &Value| keys.map(|key| part[key].clone());
    parts.iter().map(row).collect()
}

#[test]
fn savings_in_several_parts_count_once() {
    let usage = |input, output, write, read| {
        json!({"input_tokens":input,"output_tokens":output,
            "cache_creation_input_tokens":write,"cache_read_input_tokens":read})
    };
    // The two reads cost $1.11 each and $0.555 on the cheaper model. $0.48 of each is
    // what writing to the cache costs beyond reading from it. The edit costs $3.02 and
    // the failed command $4.50.
    let read = || usage(100_000, 10_000, 100_000, 50_000);
    let turns = [
        finished_turn(1, "claude-opus-5-6", "Read", read(), false),
        finished_turn(2, "us.anthropic.claude-opus-5-6", "Grep", read(), false),
        finished_turn(
            3,
            "claude-opus-5-6",
            "Edit",
            usage(500_000, 50_000, 0, 100_000),
            false,
        ),
        finished_turn(
            4,
            "claude-sonnet-4-6",
            "Bash",
            usage(1_000_000, 100_000, 0, 0),
            true,
        ),
    ];
    let home = tempfile::tempdir().unwrap();
    let path = ".claude/projects/shop/session.jsonl";
    write(home.path(), path, &turns.concat());
    let report = scan_all_ways(home.path(), END);
    let usage = report.usage_json();
    assert_eq!(usage["estimated_cost_usd"], 9.74);
    // Adding up the amounts before the overlap would give $4.025.
    assert_eq!(usage["potential_savings_usd"], 3.4475);
    assert_eq!(
        json!(amounts(&usage)),
        json!([
            ["cache_writes", 0.96, 0.5, 0.48, 0.0, 0.0, 0.48, "low"],
            ["routine_turns", 2.22, 0.5, 1.11, 0.48, 0.24, 0.87, "medium"],
            [
                "failed_tool_calls",
                9.74,
                0.25,
                2.435,
                1.35,
                0.3375,
                2.0975,
                "low"
            ],
        ])
    );
    let parts = &usage["potential_savings_parts"];
    assert_eq!(
        parts[0]["eligible_usage"],
        json!({"cache_write_tokens":200_000,"cache_read_tokens":200_000,
            "left_out_cache_write_tokens":0})
    );
    assert_eq!(
        parts[1]["eligible_usage"],
        json!({"turns":2,"models":["claude-opus-5-6"],"input_tokens":200_000,
            "output_tokens":20_000,"cache_read_tokens":100_000,"cache_write_tokens":200_000,
            "cache_write_1h_tokens":0,"cache_write_extra_cost_usd":0.96,"left_out_turns":0})
    );
    assert_eq!(
        parts[1]["compared_with"],
        json!({"model":"claude-sonnet-5-6","cost_usd":1.11,"usd_per_million_tokens":
            {"input":2.0,"output":10.0,"cache_read":0.1,"cache_write":2.5}})
    );
    assert_eq!(
        parts[2]["eligible_usage"],
        json!({"failed_tool_calls":1,"tool_calls":4})
    );
    assert!(parts.as_array().unwrap().iter().all(|part| {
        let assumption = part["assumption"].as_str().unwrap();
        !assumption.is_empty()
            && part.get("compared_with").is_some() == (part["id"] == "routine_turns")
    }));
    assert_eq!(usage["notes"], json!([]));

    let text = report.plain_text(&Scope::User);
    let (_, savings) = text.split_once("Potential savings: ").unwrap();
    let (savings, _) = savings.split_once("\n\n").unwrap();
    insta::assert_snapshot!(savings);
    // The prompt of `fix` contains the same text.
    let prompt = gentrail_local::fix::prompt(&report, &Scope::User);
    assert!(prompt.contains(savings));
}

#[test]
fn savings_leave_out_usage_without_a_price_and_say_so() {
    let day = "2026-01-10T10:00:00Z";
    let writes = json!({"input_tokens":1000,"output_tokens":100,
        "cache_creation_input_tokens":2000});
    let unpriced = claude_turn(day, "1", "acme-coder-9", Some(writes)).to_vec();
    let failed = finished_turn(
        2,
        "claude-sonnet-4-6",
        "Bash",
        json!({"input_tokens":1_000_000,"output_tokens":0}),
        true,
    );
    // omp records what a model without a list price cost.
    let recorded = |second, id, model| {
        let usage = json!({"input":1000,"output":100,"cacheWrite":2000,"cost":{"total":4.0}});
        let mut answer = omp_answer(second, id, model, usage);
        answer["message"]["content"] =
            json!([{"type":"toolCall","id":format!("call-{id}"),"name":"read","arguments":{}}]);
        answer
    };
    let recorded = vec![
        recorded(1, "a", "acme-coder-9"),
        recorded(2, "b", "gpt-5-pro"),
    ];
    const CLAUDE: &str = ".claude/projects/shop/session.jsonl";
    const OMP: &str = ".omp/agent/sessions/shop/session.jsonl";
    let scan = |files: &[(&str, &Vec<Value>)]| {
        let home = tempfile::tempdir().unwrap();
        for (path, records) in files {
            write(home.path(), path, records);
        }
        scan_all_ways(home.path(), END)
    };
    let unknown = |id, confidence| {
        let mut row = vec![Value::Null; 8];
        row[0] = json!(id);
        row[7] = json!(confidence);
        Value::Array(row)
    };

    // No price at all: the savings are as unknown as the spend.
    let usage = scan(&[(CLAUDE, &unpriced)]).usage_json();
    for key in [
        "estimated_cost_usd",
        "potential_savings_usd",
        "potential_savings_parts",
    ] {
        assert_eq!(usage.get(key), Some(&Value::Null), "{key}");
    }

    // Half of the calls failed, and the spend of the unpriced one is unknown.
    let report = scan(&[(CLAUDE, &[unpriced.clone(), failed.clone()].concat())]);
    let usage = report.usage_json();
    assert_eq!(usage["potential_savings_usd"], 1.5);
    assert_eq!(
        json!(amounts(&usage)),
        json!([
            unknown("cache_writes", "low"),
            unknown("routine_turns", "medium"),
            ["failed_tool_calls", 3.0, 0.5, 1.5, 0.0, 0.0, 1.5, "low"],
        ])
    );
    assert_eq!(report.usage().savings_text(), "$1.50+");
    assert_eq!(
        usage["notes"],
        json!(["Spend and savings leave out 3,100 tokens: no list price for acme-coder-9."])
    );

    // The spend is complete, but two parts have nothing to compare it with.
    let report = scan(&[(CLAUDE, &failed), (OMP, &recorded)]);
    let usage = report.usage_json();
    assert_eq!(usage["estimated_cost_usd"], 11.0);
    assert_eq!(usage["cost_complete"], true);
    assert_eq!(usage["potential_savings_usd"], 3.666_667);
    let parts = &usage["potential_savings_parts"];
    assert_eq!(
        parts[0]["eligible_usage"]["left_out_cache_write_tokens"],
        4000
    );
    assert_eq!(parts[1]["eligible_usage"]["left_out_turns"], 1);
    assert_eq!(parts[0]["net_usd"], Value::Null);
    assert_eq!(parts[1]["net_usd"], Value::Null);
    assert_eq!(
        usage["notes"],
        json!([
            "Savings leave out 4,000 cache write tokens and 1 turn of simple reads: no list price to compare with."
        ])
    );
    let text = report.plain_text(&Scope::User);
    assert!(text.contains("Potential savings: $3.67+ (33% of the known spend)"));
    assert!(text.contains(" unknown  Simple reads"), "{text}");
    // Without any savings the rest stays unknown too.
    let usage = scan(&[(OMP, &recorded)]).usage_json();
    assert_eq!(usage["estimated_cost_usd"], 8.0);
    assert_eq!(usage["potential_savings_usd"], Value::Null);
}
