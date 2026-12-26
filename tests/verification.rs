//! Whether a test passed after the last edit, read from made-up session files of
//! every agent.
#![allow(clippy::unwrap_used)]

mod support;

use chrono::{DateTime, Utc};
use gentrail_core::verification::{Reason, Summary};
use gentrail_core::{analysis, scan, scope::Scope};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path, process::Command};
use tempfile::TempDir;

const END: &str = "2026-02-01T00:00:00Z";

#[derive(Clone, Copy, PartialEq)]
enum Agent {
    Claude,
    Codex,
    Pi,
    Omp,
    Agy,
}

const AGENTS: [Agent; 5] = [
    Agent::Claude,
    Agent::Codex,
    Agent::Pi,
    Agent::Omp,
    Agent::Agy,
];

#[derive(Clone, Copy)]
enum Step {
    Edit(&'static str),
    FailedEdit(&'static str),
    Run(&'static str),
    Fail(&'static str),
    /// A command whose result the session never got.
    Lost(&'static str),
    Missing(&'static str),
    /// A command, whether its call failed, and what it printed.
    Says(&'static str, bool, &'static str),
    /// A call to a subagent.
    Task,
    Damaged,
}

use Step::{Damaged, Edit, Fail, FailedEdit, Lost, Missing, Run, Says, Task};

/// `None` without an edit.
type Expected = Option<Option<Reason>>;

const VERIFIED: Expected = Some(None);
const fn unknown(reason: Reason) -> Expected {
    Some(Some(reason))
}

struct Case {
    name: &'static str,
    steps: &'static [Step],
    verified: u64,
    not_verified: u64,
    unknown: Option<Reason>,
}

const fn case(name: &'static str, steps: &'static [Step], expected: Expected) -> Case {
    let (verified, unknown) = match expected {
        Some(None) => (1, None),
        Some(reason) => (0, reason),
        None => (0, None),
    };
    Case {
        name,
        steps,
        verified,
        not_verified: 0,
        unknown,
    }
}

const fn failed(name: &'static str, steps: &'static [Step]) -> Case {
    Case {
        name,
        steps,
        verified: 0,
        not_verified: 1,
        unknown: None,
    }
}

const CODE: Step = Edit("/work/src/lib.rs");
const TEST: Step = Run("cargo test");

fn table() -> Vec<Case> {
    use Reason::{
        IncompleteData as Incomplete, NoCheckSeen as NoCheck, NoResultRecorded as NoResult,
        OnlyDocsEdited as Docs, ResultHidden as Hidden, WeakerCheckOnly as Weaker,
    };
    vec![
        case("pass", &[CODE, TEST], VERIFIED),
        failed("fail", &[CODE, Fail("cargo test")]),
        case(
            "piped",
            &[CODE, Run("cargo test | tail -5")],
            unknown(Hidden),
        ),
        case(
            "piped in a wrapper",
            &[CODE, Run("nix develop -c bash -c 'cargo test 2>&1 | tail'")],
            unknown(Hidden),
        ),
        case(
            "or true",
            &[CODE, Run("cargo test || true")],
            unknown(Hidden),
        ),
        case(
            "then echo",
            &[CODE, Run("cargo test; echo done")],
            unknown(Hidden),
        ),
        case(
            "may not run",
            &[CODE, Run("true || cargo test")],
            unknown(Hidden),
        ),
        case(
            "left in the background",
            &[CODE, Run("cargo test > test.log 2>&1 &\n")],
            unknown(NoResult),
        ),
        case("after cd", &[CODE, Run("cd /work && cargo test")], VERIFIED),
        case(
            "after a line break",
            &[CODE, Run("cd /work\ncargo test\n")],
            VERIFIED,
        ),
        failed(
            "chain of checks",
            &[CODE, Fail("cargo build && cargo test")],
        ),
        case(
            "chain with another command",
            &[CODE, Fail("cargo test && git commit -m x")],
            unknown(Hidden),
        ),
        case("build only", &[CODE, Run("cargo build")], unknown(Weaker)),
        failed("lint fails", &[CODE, TEST, Fail("cargo clippy")]),
        case(
            "build then test",
            &[CODE, Fail("cargo build"), TEST],
            VERIFIED,
        ),
        case("docs only", &[Edit("/work/README.md"), TEST], unknown(Docs)),
        case("no result", &[CODE, Lost("cargo test")], unknown(NoResult)),
        case(
            "no such command",
            &[CODE, Missing("pytest")],
            unknown(NoResult),
        ),
        case("edit after the test", &[CODE, TEST, CODE], unknown(NoCheck)),
        case(
            "docs after the test",
            &[CODE, TEST, Edit("/work/CHANGELOG.md")],
            VERIFIED,
        ),
        case(
            "started by another tool",
            &[CODE, Run("uv run --group dev pytest -q")],
            VERIFIED,
        ),
        case(
            "script of the project",
            &[
                CODE,
                Run("bash scripts/run_tests.sh"),
                Run("git commit -m x"),
            ],
            VERIFIED,
        ),
        failed("commit without a test", &[CODE, Run("git commit -m x")]),
        case(
            "commit after a test",
            &[CODE, TEST, Run("git commit -m x && git push")],
            VERIFIED,
        ),
        case(
            "test in the commit call",
            &[CODE, Run("cargo test && git commit -m x")],
            VERIFIED,
        ),
        case(
            "test after the commit",
            &[CODE, Run("git commit -m x"), TEST],
            unknown(NoCheck),
        ),
        case(
            "shell edit after the test",
            &[CODE, TEST, Run("sed -i s/a/b/ src/lib.rs")],
            unknown(Incomplete),
        ),
        case(
            "file written after the test",
            &[CODE, TEST, Run("cat > src/new.rs <<'END'\nfn a() {}\nEND")],
            unknown(Incomplete),
        ),
        case(
            "shell edit only",
            &[Run("sed -i s/a/b/ src/lib.rs"), TEST],
            None,
        ),
        case("fixed", &[CODE, Fail("cargo test"), TEST], VERIFIED),
        case(
            "last one hidden",
            &[CODE, TEST, Run("cargo test | tail")],
            unknown(Hidden),
        ),
        case("failed edit", &[FailedEdit("/work/src/lib.rs"), TEST], None),
        case("no edit", &[TEST], None),
        case(
            "damaged record",
            &[CODE, TEST, Damaged],
            unknown(Incomplete),
        ),
    ]
}

fn time(index: usize) -> String {
    format!("2026-01-10T10:{:02}:{:02}Z", index / 60, index % 60)
}

/// The lines of one session file. `header` adds fields for a subagent.
fn lines(agent: Agent, session: &str, header: &Value, steps: &[Step]) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |mut record: Value| {
        if agent == Agent::Claude {
            record["sessionId"] = json!(session);
            for (key, value) in header.as_object().unwrap() {
                record[key] = value.clone();
            }
        }
        record["timestamp"] = json!(time(out.len()));
        out.push(record.to_string());
    };
    let mut first = match agent {
        Agent::Claude => None,
        Agent::Codex => Some(json!({"type":"session_meta","payload":{"id":session}})),
        _ => Some(json!({"type":"session","id":session,"cwd":"/work"})),
    };
    if let Some(first) = &mut first {
        let target = if agent == Agent::Codex {
            &mut first["payload"]
        } else {
            first
        };
        for (key, value) in header.as_object().unwrap() {
            target[key] = value.clone();
        }
    }
    if let Some(first) = first {
        add(first);
    }
    let mut damaged = false;
    for (index, step) in steps.iter().enumerate() {
        let id = format!("{session}-{index}");
        let (input, result) = match *step {
            Edit(path) => (Ok(path), Some((false, ""))),
            FailedEdit(path) => (Ok(path), Some((true, ""))),
            Run(command) => (Err(command), Some((false, ""))),
            Fail(command) => (Err(command), Some((true, "test failed"))),
            Lost(command) => (Err(command), None),
            Missing(command) => (Err(command), Some((true, "sh: command not found"))),
            Says(command, error, text) => (Err(command), Some((error, text))),
            Task => (Err(""), Some((false, ""))),
            Damaged => {
                damaged = true;
                continue;
            }
        };
        let task = matches!(step, Task);
        match agent {
            Agent::Claude => {
                let (name, input) = match input {
                    _ if task => ("Task", json!({"prompt":"work"})),
                    Ok(path) => ("Edit", json!({"file_path":path})),
                    Err(command) => ("Bash", json!({"command":command})),
                };
                add(
                    json!({"type":"assistant","message":{"role":"assistant","id":id,
                    "content":[{"type":"tool_use","id":id,"name":name,"input":input}]}}),
                );
                if let Some((error, text)) = result {
                    add(json!({"type":"user","message":{"role":"user","content":[
                        {"type":"tool_result","tool_use_id":id,"is_error":error,"content":text}]}}));
                }
            }
            Agent::Codex => {
                let (kind, output) = match input {
                    Ok(path) if !task => {
                        add(
                            json!({"type":"response_item","payload":{"type":"custom_tool_call",
                            "name":"apply_patch","call_id":id,"input":format!(
                                "*** Begin Patch\n*** Update File: {path}\n*** End Patch")}}),
                        );
                        ("custom_tool_call_output", "")
                    }
                    input => {
                        let (name, arguments) = if task {
                            ("spawn_agent", json!({"message":"work"}))
                        } else {
                            ("exec_command", json!({"cmd":input.err()}))
                        };
                        add(
                            json!({"type":"response_item","payload":{"type":"function_call",
                            "name":name,"call_id":id,"arguments":arguments.to_string()}}),
                        );
                        ("function_call_output", "")
                    }
                };
                if let Some((error, text)) = result {
                    let code = i32::from(error);
                    add(
                        json!({"type":"response_item","payload":{"type":kind,"call_id":id,
                        "output":format!("Process exited with code {code}\nOutput:\n{text}{output}")}}),
                    );
                }
            }
            _ => {
                let (name, arguments) = match input {
                    _ if task => ("task", json!({"agent":"task"})),
                    Ok(path) => ("edit", json!({"path":path})),
                    Err(command) => ("bash", json!({"command":command})),
                };
                add(
                    json!({"type":"message","message":{"role":"assistant","stopReason":"toolUse",
                    "content":[{"type":"toolCall","id":id,"name":name,"arguments":arguments}]}}),
                );
                if let Some((error, text)) = result {
                    add(
                        json!({"type":"message","message":{"role":"toolResult","toolCallId":id,
                        "isError":error,"content":[{"type":"text","text":text}]}}),
                    );
                }
            }
        }
    }
    if damaged {
        out.push("{not json".to_owned());
    }
    out
}

fn varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn number(tag: u64, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    varint(tag << 3, &mut out);
    varint(value, &mut out);
    out
}

fn bytes(tag: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(tag << 3 | 2, &mut out);
    varint(value.len() as u64, &mut out);
    out.extend_from_slice(value);
    out
}

/// Antigravity keeps a protobuf step for each call that ran.
fn conversation(path: &Path, steps: &[Step]) {
    let database = Connection::open(path).unwrap();
    database
        .execute_batch("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_payload BLOB NOT NULL)")
        .unwrap();
    let start = DateTime::parse_from_rfc3339("2026-01-10T10:00:00Z")
        .unwrap()
        .timestamp() as u64;
    for (index, step) in steps.iter().enumerate() {
        let (input, failed, lost) = match *step {
            Edit(path) => (Ok(path), false, false),
            FailedEdit(path) => (Ok(path), true, false),
            Run(command) => (Err(command), false, false),
            Fail(command) | Missing(command) => (Err(command), true, false),
            Lost(command) => (Err(command), false, true),
            Says(command, error, _) => (Err(command), error, false),
            Task => (Err(""), false, false),
            Damaged => continue,
        };
        let text = if matches!(step, Missing(_)) {
            "sh: command not found"
        } else {
            "output"
        };
        let (kind, name, arguments, body) = match input {
            _ if matches!(step, Task) => (
                132,
                "invoke_subagent",
                json!({"Prompt":"work"}),
                bytes(140, &bytes(2, &bytes(1, b"done"))),
            ),
            Ok(path) => (
                132,
                "replace_file_content",
                json!({"TargetFile":path}),
                bytes(140, &bytes(2, &bytes(1, b"done"))),
            ),
            Err(command) => (
                21,
                "run_command",
                json!({"CommandLine":command}),
                bytes(
                    28,
                    &[
                        number(6, u64::from(failed)),
                        bytes(21, &bytes(1, text.as_bytes())),
                    ]
                    .concat(),
                ),
            ),
        };
        let call = [
            bytes(1, format!("call-{index}").as_bytes()),
            bytes(2, name.as_bytes()),
            bytes(3, arguments.to_string().as_bytes()),
        ]
        .concat();
        let metadata = [bytes(1, &number(1, start + index as u64)), bytes(4, &call)].concat();
        // 3 is done, 7 is an error and 12 has no outcome.
        let status = if lost {
            12
        } else if failed {
            7
        } else {
            3
        };
        let payload = [
            number(1, kind),
            number(4, status),
            bytes(5, &metadata),
            body,
        ]
        .concat();
        database
            .execute(
                "INSERT INTO steps VALUES (?, ?)",
                rusqlite::params![index as i64, payload],
            )
            .unwrap();
    }
}

fn path(home: &Path, agent: Agent, session: &str) -> std::path::PathBuf {
    home.join(match agent {
        Agent::Claude => format!(".claude/projects/work/{session}.jsonl"),
        Agent::Codex => format!(".codex/sessions/{session}.jsonl"),
        Agent::Pi => format!(".pi/agent/sessions/work/{session}.jsonl"),
        Agent::Omp => format!(".omp/agent/sessions/work/{session}.jsonl"),
        Agent::Agy => format!(".gemini/antigravity-cli/conversations/{session}.db"),
    })
}

fn write(home: &Path, agent: Agent, session: &str, header: &Value, steps: &[Step]) {
    let path = path(home, agent, session);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    if agent == Agent::Agy {
        let _ = fs::remove_file(&path);
        conversation(&path, steps);
        return;
    }
    let mut file = fs::File::create(path).unwrap();
    for line in lines(agent, session, header, steps) {
        writeln!(file, "{line}").unwrap();
    }
}

fn end() -> DateTime<Utc> {
    END.parse().unwrap()
}

fn summary(home: &Path) -> Summary {
    analysis::scan(home, end(), &Scope::User)
        .unwrap()
        .report
        .verification
        .unwrap()
}

#[test]
fn every_agent_format_gets_the_same_state() {
    let mut wrong = Vec::new();
    for agent in AGENTS {
        for case in table() {
            // Antigravity keeps no line that can be damaged.
            let damaged = case.steps.iter().any(|step| matches!(step, Damaged));
            if agent == Agent::Agy && damaged {
                continue;
            }
            let home = TempDir::new().unwrap();
            write(home.path(), agent, "one", &json!({}), case.steps);
            let expected = Summary {
                verified: case.verified,
                not_verified: case.not_verified,
                unknown: case.unknown.map(|reason| (reason, 1)).into_iter().collect(),
            };
            let found = summary(home.path());
            // The second scan reads what the first one kept.
            let cached = scan::scan_cached(home.path(), end(), &Scope::User)
                .unwrap()
                .verification
                .unwrap();
            if found != expected || cached != expected {
                wrong.push(format!(
                    "{} · {}: {found:?} {cached:?}",
                    agent as u8, case.name
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_edits_of_a_subagent_count_for_the_session_that_started_it() {
    let linked = [
        (Agent::Claude, json!({"isSidechain":true}), "parent"),
        (Agent::Codex, json!({"parent_thread_id":"parent"}), "child"),
    ];
    for (agent, header, id) in linked {
        let home = TempDir::new().unwrap();
        write(
            home.path(),
            agent,
            "parent",
            &json!({}),
            &[CODE, TEST, Task],
        );
        assert_eq!(summary(home.path()).verified, 1);
        // The subagent edits after the test of the session above it.
        let child = if agent == Agent::Claude { "parent" } else { id };
        let file = path(home.path(), agent, "parent/subagents/agent-1");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let later = [Run("ls"), Run("ls"), Run("ls"), Run("ls"), CODE];
        fs::write(file, lines(agent, child, &header, &later).join("\n") + "\n").unwrap();
        let found = summary(home.path());
        assert_eq!(found.sessions(), 1, "{found:?}");
        assert_eq!(found.unknown.get(&Reason::NoCheckSeen), Some(&1));
        // Without the session above it, the state can't be told.
        fs::remove_file(path(home.path(), agent, "parent")).unwrap();
        let found = summary(home.path());
        assert_eq!(found.unknown.get(&Reason::IncompleteData), Some(&1));
    }
    // Without a file of the subagent, its edits are not known.
    for agent in [Agent::Pi, Agent::Omp, Agent::Agy] {
        let home = TempDir::new().unwrap();
        write(
            home.path(),
            agent,
            "parent",
            &json!({}),
            &[CODE, TEST, Task],
        );
        let found = summary(home.path());
        assert_eq!(found.unknown.get(&Reason::IncompleteData), Some(&1));
        write(
            home.path(),
            agent,
            "parent",
            &json!({}),
            &[CODE, Task, TEST],
        );
        assert_eq!(summary(home.path()).verified, 1);
    }
}

#[test]
fn omp_subagents_count_for_the_session_whose_folder_they_are_in() {
    const SESSION: &str = "2026-01-10T10-00-00-000Z_parent";
    let wait = |steps: &[Step]| [&[Run("ls"); 4], steps].concat();
    let both = |home: &Path| {
        let found = summary(home);
        // The second scan reads what the first one kept.
        let cached = scan::scan_cached(home, end(), &Scope::User).unwrap();
        assert_eq!(cached.verification.unwrap(), found);
        found
    };
    let judge = |session: &[Step], subagents: &[(&str, Vec<Step>)]| {
        let home = TempDir::new().unwrap();
        write(home.path(), Agent::Omp, SESSION, &json!({}), session);
        for (name, steps) in subagents {
            let name = format!("{SESSION}/{name}");
            write(home.path(), Agent::Omp, &name, &json!({}), steps);
        }
        both(home.path())
    };
    let one = |reason: Option<Reason>| Summary {
        verified: u64::from(reason.is_none()),
        not_verified: 0,
        unknown: reason.map(|reason| (reason, 1)).into_iter().collect(),
    };
    // The subagents edit, and the session above them runs the test.
    let edits = [("Fix", vec![CODE]), ("Fix/Again", vec![Run("ls"), CODE])];
    assert_eq!(judge(&wait(&[Task, TEST]), &edits), one(None));
    // The subagent edits after the test.
    let late = [("Fix", wait(&[CODE]))];
    assert_eq!(
        judge(&[CODE, TEST, Task], &late),
        one(Some(Reason::NoCheckSeen))
    );
    // The file of the subagent shows that it didn't edit.
    let reads = [("Look", wait(&[]))];
    assert_eq!(judge(&[CODE, TEST, Task], &reads), one(None));
    // Without the session above them, their state can't be told.
    let home = TempDir::new().unwrap();
    let name = format!("{SESSION}/Fix");
    write(home.path(), Agent::Omp, &name, &json!({}), &[CODE, TEST]);
    assert_eq!(both(home.path()), one(Some(Reason::IncompleteData)));
}

#[test]
fn a_session_that_grows_is_judged_again() {
    let home = TempDir::new().unwrap();
    let steps = [CODE, TEST, CODE];
    let all = lines(Agent::Omp, "one", &json!({}), &steps);
    let file = path(home.path(), Agent::Omp, "one");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    // Up to the first edit and the call of the test, without its result.
    fs::write(&file, all[..4].join("\n") + "\n").unwrap();
    assert_eq!(
        summary(home.path()).unknown.get(&Reason::NoResultRecorded),
        Some(&1)
    );
    for (length, verified) in [(5, 1), (all.len(), 0)] {
        fs::write(&file, all[..length].join("\n") + "\n").unwrap();
        assert_eq!(summary(home.path()).verified, verified);
    }
}

#[test]
fn scan_output_shows_three_counts_that_add_up() {
    let home = TempDir::new().unwrap();
    let text = |json: bool| {
        let output = Command::new(support::gentrail_bin())
            .args(["scan", if json { "--json" } else { "--text" }])
            .args(["--as-of", END, "--home"])
            .arg(home.path())
            .env("GENTRAIL_CREDSTORE", "file")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    write(home.path(), Agent::Omp, "none", &json!({}), &[TEST]);
    assert!(text(false).contains("Tested after the last edit: no sessions with edits."));
    let value: Value = serde_json::from_str(&text(true)).unwrap();
    assert_eq!(value["verification"], json!({"sessions_with_edits":0}));
    write(home.path(), Agent::Omp, "a", &json!({}), &[CODE, TEST]);
    write(
        home.path(),
        Agent::Omp,
        "b",
        &json!({}),
        &[CODE, Fail("cargo test")],
    );
    write(home.path(), Agent::Omp, "c", &json!({}), &[CODE]);
    assert!(text(false).contains(
        "Tested after the last edit: 1 verified, 1 not verified, 1 unknown (50% of known)\n  \
         Unknown: no check seen 1\n"
    ));
    let value: Value = serde_json::from_str(&text(true)).unwrap();
    assert_eq!(
        value["verification"],
        json!({"sessions_with_edits":3,"verified":1,"not_verified":1,"unknown":1,
            "unknown_reasons":{"no_check_seen":1},"verified_percent":50})
    );
    // More than half unknown gives no percentage.
    write(home.path(), Agent::Omp, "d", &json!({}), &[CODE]);
    write(home.path(), Agent::Omp, "e", &json!({}), &[CODE]);
    assert!(text(false).contains("3 unknown\n"));
}

/// One call of omp with what its result record holds, or a message of omp's own.
enum Omp {
    Call(&'static str, Value),
    Result(&'static str, Value, Value),
    /// The message about a background job that ended.
    Ended(&'static str),
}

fn omp_judge(steps: &[Omp]) -> Summary {
    let mut records = vec![json!({"type":"session","version":3,"id":"s","cwd":"/work"})];
    for (index, step) in steps.iter().enumerate() {
        let at = |place| format!("2026-01-10T10:{index:02}:{place:02}Z");
        let (name, arguments, details) = match step {
            Omp::Call(name, arguments) => (name, arguments, Value::Null),
            Omp::Result(name, arguments, details) => (name, arguments, details.clone()),
            Omp::Ended(status) => {
                records.push(json!({"type":"custom_message","customType":"async-result",
                    "timestamp":at(0),"content":"<system-notice>","display":true,
                    "details":{"jobs":[{"jobId":"cargo-test","type":"bash","status":status}]}}));
                continue;
            }
        };
        let id = format!("call-{index}");
        records.push(
            json!({"type":"message","timestamp":at(0),"message":{"role":"assistant",
            "content":[{"type":"toolCall","id":id,"name":name,"arguments":arguments}]}}),
        );
        records.push(
            json!({"type":"message","timestamp":at(1),"message":{"role":"toolResult",
            "toolCallId":id,"toolName":name,"isError":false,"details":details,
            "content":[{"type":"text","text":"ok"}]}}),
        );
    }
    let home = TempDir::new().unwrap();
    let file = path(home.path(), Agent::Omp, "s");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let lines: Vec<_> = records.iter().map(Value::to_string).collect();
    fs::write(&file, lines.join("\n") + "\n").unwrap();
    let found = summary(home.path());
    let cached = scan::scan_cached(home.path(), end(), &Scope::User).unwrap();
    assert_eq!(cached.verification.unwrap(), found);
    found
}

fn omp_edit(input: &str) -> Omp {
    Omp::Call("edit", json!({ "input": input }))
}

fn omp_test() -> Omp {
    Omp::Call("bash", json!({"command":"cargo test"}))
}

fn one(expected: Expected) -> Summary {
    Summary {
        verified: u64::from(expected == VERIFIED),
        not_verified: 0,
        unknown: expected
            .flatten()
            .map(|reason| (reason, 1))
            .into_iter()
            .collect(),
    }
}

#[test]
fn omp_names_the_files_of_an_edit_inside_its_input() {
    let docs = unknown(Reason::OnlyDocsEdited);
    let code = unknown(Reason::NoCheckSeen);
    let cases = [
        ("[/work/a.md#1A2B]\nPUT 1.=1:\n+x", docs),
        (
            "*** Begin Patch\n[a.md]\nPUT >$:\n+[b.rs]\n*** End Patch",
            docs,
        ),
        ("[a.md#1A2B]\nPUT >$:\n+x\n[docs/b.md#0F0F]\nREM", docs),
        ("@@:open a.md\n@@:find\n[package]\n@@:rep\nx", docs),
        ("[a.md#1A2B]\nPUT >$:\n+x\n[src/b.rs#0F0F]\nREM", code),
        ("[a.md#1A2B]\nMV src/b.rs", code),
        ("@@:open a.md\n@@:find\nx\n@@:open b.rs\n@@:find\ny", code),
        (
            "*** Begin Patch\n*** Update File: a.md\n*** Move to: b.rs",
            code,
        ),
        ("[a.md#1A2B]\n[src/b.rs#0F0F\nPUT >$:\n+x", code),
        ("no file named here", code),
    ];
    for (input, expected) in cases {
        assert_eq!(omp_judge(&[omp_edit(input)]), one(expected), "{input}");
    }
    let write = json!({"path":"[a.md#1A2B]","content":"x"});
    assert_eq!(omp_judge(&[Omp::Call("write", write)]), one(docs));
    let moved = json!({"path":"a.md","edits":[{"op":"update","rename":"b.rs","diff":"@@"}]});
    assert_eq!(omp_judge(&[Omp::Call("edit", moved)]), one(code));
    // Docs after a passing test don't hide it.
    let after = [
        omp_edit("[src/b.rs#0F0F]\nREM"),
        omp_test(),
        omp_edit("[a.md#1A2B]\nREM"),
    ];
    assert_eq!(omp_judge(&after), one(VERIFIED));
}

#[test]
fn a_scratch_file_needs_no_test() {
    let edit = || omp_edit("[src/b.rs#0F0F]\nREM");
    for file in [
        "/tmp/x.py",
        "/private/tmp/a/x.py",
        "/var/folders/ab/x.py",
        "local://plan.py",
    ] {
        let scratch = || Omp::Call("write", json!({"path": file, "content": "x"}));
        let steps = [edit(), omp_test(), scratch()];
        assert_eq!(omp_judge(&steps), one(VERIFIED), "{file}");
        assert_eq!(omp_judge(&[scratch()]).sessions(), 0, "{file}");
    }
    // These send a message, control a job or change a setting.
    for address in ["agent://Fix", "proc://cargo-test/kill", "cfg://theme"] {
        let write = Omp::Call("write", json!({"path": address, "content": "x"}));
        let steps = [edit(), omp_test(), write];
        assert_eq!(omp_judge(&steps), one(VERIFIED), "{address}");
    }
    // A relative path is part of the work.
    let relative = Omp::Call("write", json!({"path":"tmp/x.py","content":"x"}));
    let steps = [edit(), omp_test(), relative];
    assert_eq!(omp_judge(&steps), one(unknown(Reason::NoCheckSeen)));
}

#[test]
fn a_command_that_still_runs_has_not_passed() {
    let edit = || omp_edit("[src/b.rs#0F0F]\nREM");
    let test = |details| Omp::Result("bash", json!({"command":"cargo test"}), details);
    let running = || test(json!({"async":{"state":"running","jobId":"cargo-test","type":"bash"}}));
    let lost = one(unknown(Reason::NoResultRecorded));
    assert_eq!(omp_judge(&[edit(), running()]), lost);
    let service = test(json!({"service":{"name":"tests","state":"running"}}));
    assert_eq!(omp_judge(&[edit(), service]), lost);
    // The later message says how the job ended.
    let steps = [edit(), running(), Omp::Ended("completed")];
    assert_eq!(omp_judge(&steps), one(VERIFIED));
    let steps = [edit(), running(), Omp::Ended("failed")];
    assert_eq!(omp_judge(&steps).not_verified, 1);
    let steps = [edit(), running(), Omp::Ended("cancelled")];
    assert_eq!(omp_judge(&steps), lost);
    // `wait` or a read of the job can hand over the result instead.
    let waited = |status: &str, exit: Option<i32>| {
        let mut job = json!({"id":"cargo-test","type":"bash","status":status});
        if let Some(exit) = exit {
            job["exitCode"] = json!(exit);
        }
        Omp::Result("wait", json!({}), json!({"op":"wait","jobs":[job]}))
    };
    let steps = [edit(), running(), waited("completed", None)];
    assert_eq!(omp_judge(&steps), one(VERIFIED));
    let steps = [edit(), running(), waited("failed", Some(101))];
    assert_eq!(omp_judge(&steps).not_verified, 1);
    for open in [waited("running", None), waited("completed", Some(1))] {
        assert_eq!(omp_judge(&[edit(), running(), open]), lost);
    }
    // A wait that timed out leaves the job open for a later one.
    let timed_out = waited("running", None);
    let steps = [edit(), running(), timed_out, waited("completed", None)];
    assert_eq!(omp_judge(&steps), one(VERIFIED));
    let job = json!({"id":"cargo-test","type":"bash","status":"completed"});
    let read = Omp::Result(
        "read",
        json!({"path":"proc://cargo-test"}),
        json!({"proc":{"job":job.clone()}}),
    );
    let in_bash = Omp::Result(
        "bash",
        json!({"command":"wait"}),
        json!({"toolCommands":[{"inner":{"op":"wait","jobs":[job]}}]}),
    );
    for collected in [read, in_bash] {
        let steps = [edit(), running(), collected];
        assert_eq!(omp_judge(&steps), one(VERIFIED));
    }
    // The job ran the code from before this edit.
    let steps = [edit(), running(), edit(), Omp::Ended("completed")];
    assert_eq!(omp_judge(&steps), one(unknown(Reason::NoCheckSeen)));
    // Another job got the same ID.
    let reused = Omp::Result(
        "bash",
        json!({"command":"sleep 9 &"}),
        json!({"backgroundJobs":[{"id":"cargo-test"}]}),
    );
    let steps = [edit(), running(), reused, Omp::Ended("completed")];
    assert_eq!(omp_judge(&steps), lost);
}

#[test]
fn an_applied_ast_edit_is_an_edit() {
    let edit = || omp_edit("[src/b.rs#0F0F]\nREM");
    let preview = Omp::Result(
        "ast_edit",
        json!({"ops":[],"paths":["src"]}),
        json!({"applied":false,"totalReplacements":1}),
    );
    let applied = json!({"action":"apply","sourceToolName":"ast_edit",
        "sourceResultDetails":{"applied":true,"totalReplacements":1,"files":["src/b.rs"]}});
    let resolve = Omp::Result("resolve", json!({"reason":"ok"}), applied.clone());
    let in_bash = Omp::Result(
        "bash",
        json!({"command":"resolve ok"}),
        json!({"toolCommands":[{"tool":"resolve","mode":"execute","exitCode":0,"inner":applied}]}),
    );
    assert_eq!(omp_judge(&[edit(), omp_test(), preview]), one(VERIFIED));
    for apply in [resolve, in_bash] {
        let steps = [edit(), omp_test(), apply];
        assert_eq!(omp_judge(&steps), one(unknown(Reason::NoCheckSeen)));
    }
}

const CARGO_OK: &str = "test result: ok. 2 passed; 0 failed; 0 ignored";
const CARGO_BAD: &str = "test result: FAILED. 1 passed; 1 failed; 0 ignored";
const BOTH: &str = "test result: ok. 2 passed; 0 failed\ntest result: FAILED. 0 passed; 1 failed\n\
                    test result: ok. 3 passed; 0 failed";
const BUN_OK: &str = "bun test v1.2.20\n\n 12 pass\n 0 fail\n 24 expect() calls\n\
                      Ran 12 tests across 3 files. [45.00ms]";
const BUN_BAD: &str = "\u{1b}[0m\u{1b}[32m 11 pass\u{1b}[0m\n\u{1b}[31m 1 fail\u{1b}[0m\n\
                       Ran 12 tests across 3 files. [45.00ms]";

#[test]
fn a_hidden_result_of_a_test_is_read_from_its_output() {
    let hidden = unknown(Reason::ResultHidden);
    let piped = "cargo test 2>&1 | tail -5";
    let chained = "rm x && cargo test";
    let bun = "bun test 2>&1 | tail -5";
    // The command, whether its call failed, the output, and the state.
    // `None` is not verified.
    let cases: &[(&str, bool, &str, Option<Expected>)] = &[
        (piped, false, CARGO_OK, Some(VERIFIED)),
        (piped, false, CARGO_BAD, None),
        (piped, false, BOTH, None),
        (piped, false, "running 2 tests", Some(hidden)),
        (
            piped,
            false,
            "\u{1b}[32mtest result: ok.\u{1b}[0m 2 passed",
            Some(VERIFIED),
        ),
        ("cargo test | head -20", false, CARGO_OK, Some(hidden)),
        ("cargo test | head -20", false, CARGO_BAD, None),
        ("cargo test || true", false, CARGO_BAD, None),
        ("cargo test; echo done", false, CARGO_OK, Some(VERIFIED)),
        ("go test ./... | tail", false, CARGO_OK, Some(hidden)),
        // What starts the runner doesn't matter.
        (
            "uv run pytest -q | tail -3",
            false,
            "== 2 passed in 0.10s ==",
            Some(VERIFIED),
        ),
        (
            "npx vitest run | tail",
            false,
            "      Tests  2 passed (2)",
            Some(VERIFIED),
        ),
        (
            "cargo +nightly test | tail",
            false,
            CARGO_OK,
            Some(VERIFIED),
        ),
        ("scripts/test.sh | tail", false, CARGO_OK, Some(VERIFIED)),
        ("scripts/test.sh | tail", false, CARGO_BAD, None),
        ("npm run test:unit | tail", false, "all good", Some(hidden)),
        (chained, true, CARGO_BAD, None),
        (chained, true, CARGO_OK, Some(hidden)),
        // A status that the call shows decides.
        ("cargo test", false, CARGO_BAD, Some(VERIFIED)),
        (bun, false, BUN_OK, Some(VERIFIED)),
        (bun, false, BUN_BAD, None),
        (bun, false, " 3 fail\n 2 pass", Some(hidden)),
        (
            bun,
            false,
            " 0 pass\n 0 fail\nRan 0 tests across 1 file.",
            Some(hidden),
        ),
        (
            bun,
            false,
            " 1 pass\n 0 fail\n 1 error\nRan 1 test across 1 file.",
            Some(hidden),
        ),
        // Claude Code keeps only the start of a long output.
        (
            piped,
            false,
            "<persisted-output>\ntest result: ok. 2 passed",
            Some(hidden),
        ),
        // Nothing prints a pass line of a lint that is read.
        (
            "cargo clippy | tail",
            false,
            "error: could not compile `a`",
            Some(hidden),
        ),
        (
            "cargo test &",
            false,
            CARGO_OK,
            Some(unknown(Reason::NoResultRecorded)),
        ),
    ];
    let mut wrong = Vec::new();
    for agent in [Agent::Claude, Agent::Codex, Agent::Pi, Agent::Omp] {
        for &(command, error, output, expected) in cases {
            let home = TempDir::new().unwrap();
            let steps = [CODE, Says(command, error, output)];
            write(home.path(), agent, "one", &json!({}), &steps);
            let expected = expected.map_or_else(
                || Summary {
                    not_verified: 1,
                    ..one(None)
                },
                one,
            );
            let found = summary(home.path());
            if found != expected {
                wrong.push(format!(
                    "{} · {command} · {output:?}: {found:?}",
                    agent as u8
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_older_codex_record_wraps_the_output_in_json() {
    let home = TempDir::new().unwrap();
    let steps = [CODE, Run("cargo test | tail")];
    let mut all = lines(Agent::Codex, "one", &json!({}), &steps);
    let mut last: Value = serde_json::from_str(all.last().unwrap()).unwrap();
    let wrapped = json!({"output": format!("running\n{CARGO_OK}\n"), "metadata": {"exit_code": 0}});
    last["payload"]["output"] = json!(wrapped.to_string());
    *all.last_mut().unwrap() = last.to_string();
    let file = path(home.path(), Agent::Codex, "one");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, all.join("\n") + "\n").unwrap();
    assert_eq!(summary(home.path()), one(VERIFIED));
}

const UNITTEST_OK: &str = "..\n----\nRan 12 tests in 0.034s\n\nOK";
const UNITTEST_BAD: &str = "Ran 12 tests in 0.034s\n\nFAILED (failures=1)";
const NODE_OK: &str = "# tests 12\n# pass 12\n# fail 0\n# cancelled 0";
const NODE_BAD: &str = "\u{2139} pass 11\n\u{2139} fail 1";
const PYTEST_OK: &str = "== 2 passed in 0.10s ==";
const PYTEST_BAD: &str = "== 1 failed, 1 passed in 0.10s ==";
const VITEST_OK: &str = "      Tests  2 passed (2)";
const VITEST_BAD: &str = "      Tests  1 failed | 1 passed (2)";
const GO_OK: &str = "ok  \texample.test/a\t0.21s";

/// The states of `cases` for Claude Code, Codex and omp. A case is a command,
/// whether its call failed, its output, and the state. `None` is not verified.
fn judge_commands(cases: &[(&'static str, bool, &'static str, Option<Expected>)]) {
    let mut wrong = Vec::new();
    for agent in [Agent::Claude, Agent::Codex, Agent::Omp] {
        for &(command, error, output, expected) in cases {
            let home = TempDir::new().unwrap();
            let steps = [CODE, Says(command, error, output)];
            write(home.path(), agent, "one", &json!({}), &steps);
            let expected = expected.map_or_else(
                || Summary {
                    not_verified: 1,
                    ..one(None)
                },
                one,
            );
            let found = summary(home.path());
            if found != expected {
                wrong.push(format!(
                    "{} · {command} · {output:?}: {found:?}",
                    agent as u8
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn python_and_node_tests_are_known_programs() {
    let none = Some(unknown(Reason::NoCheckSeen));
    let mut cases = Vec::new();
    for (command, ok, bad) in [
        ("python3.12 -m unittest", UNITTEST_OK, UNITTEST_BAD),
        (
            ".venv/bin/python -m unittest discover -s tests",
            UNITTEST_OK,
            UNITTEST_BAD,
        ),
        ("python -W error -m unittest", UNITTEST_OK, UNITTEST_BAD),
        (
            "PYTHONPATH=src python -m unittest",
            UNITTEST_OK,
            UNITTEST_BAD,
        ),
        ("python -u -m pytest", PYTEST_OK, PYTEST_BAD),
        ("node --test", NODE_OK, NODE_BAD),
        ("node --test tests/", NODE_OK, NODE_BAD),
        ("node --import tsx --test", NODE_OK, NODE_BAD),
        ("npx tsx --test", NODE_OK, NODE_BAD),
        ("timeout 300 pytest", PYTEST_OK, PYTEST_BAD),
        ("time pytest", PYTEST_OK, PYTEST_BAD),
        ("npx vitest run", VITEST_OK, VITEST_BAD),
        ("./node_modules/.bin/vitest run", VITEST_OK, VITEST_BAD),
        (
            "node node_modules/vitest/vitest.mjs run",
            VITEST_OK,
            VITEST_BAD,
        ),
        (
            "node --experimental-vm-modules node_modules/jest/bin/jest.js",
            "Tests:       2 passed, 2 total",
            "Tests:       1 failed, 1 passed, 2 total",
        ),
        (
            "node --import tsx node_modules/.bin/vitest run",
            VITEST_OK,
            VITEST_BAD,
        ),
        ("(cd web && npx vitest run)", VITEST_OK, VITEST_BAD),
    ] {
        // The command sets the exit status, so it needs no summary.
        cases.push((command, false, ok, Some(VERIFIED)));
        cases.push((command, false, "", Some(VERIFIED)));
        cases.push((command, true, bad, None));
    }
    let piped = "python -m unittest 2>&1 | tail -3";
    let hidden = Some(unknown(Reason::ResultHidden));
    cases.extend([
        (piped, false, UNITTEST_OK, Some(VERIFIED)),
        (piped, false, UNITTEST_BAD, None),
        (
            piped,
            false,
            "Ran 3 tests in 0.1s\n\nOK (skipped=1)",
            Some(VERIFIED),
        ),
        (
            piped,
            false,
            "Ran 3 tests in 0.1s\n\nOK (skipped=3)",
            hidden,
        ),
        (piped, false, "Ran 0 tests in 0.000s\n\nOK", hidden),
        (piped, false, "OK", hidden),
        ("node --test | tail -9", false, NODE_OK, Some(VERIFIED)),
        ("node --test | tail -9", false, NODE_BAD, None),
        ("node --test | grep pass", false, "# pass 11", hidden),
        ("node server.js --test", false, NODE_OK, none),
        ("node server.js vitest.mjs", false, "", none),
    ]);
    judge_commands(&cases);
}

#[test]
fn a_runner_that_a_command_only_names_needs_a_clear_result() {
    let none = Some(unknown(Reason::NoCheckSeen));
    let mut cases = Vec::new();
    for (command, ok, bad) in [
        (
            "run() { python -m unittest; }; run",
            UNITTEST_OK,
            UNITTEST_BAD,
        ),
        ("if ! pytest; then exit 1; fi", PYTEST_OK, PYTEST_BAD),
        ("{ cargo test; }", CARGO_OK, CARGO_BAD),
        ("if ! cargo test; then exit 1; fi", CARGO_OK, CARGO_BAD),
        ("eval \"pytest -q\"", PYTEST_OK, PYTEST_BAD),
        (
            "out=$(pytest -q 2>&1); echo \"$out\"",
            PYTEST_OK,
            PYTEST_BAD,
        ),
        ("echo \"$(pytest -q)\"", PYTEST_OK, PYTEST_BAD),
        ("ssh host 'cd app && pytest -q'", PYTEST_OK, PYTEST_BAD),
        (
            "ssh -p 22 user@host \"bash -lc 'pytest'\"",
            PYTEST_OK,
            PYTEST_BAD,
        ),
        ("docker compose exec web pytest", PYTEST_OK, PYTEST_BAD),
        (
            "docker exec app go test ./...",
            GO_OK,
            "--- FAIL: TestA (0.00s)",
        ),
        ("ssh host 'node --test'", NODE_OK, NODE_BAD),
        (
            "ssh host 'node node_modules/vitest/vitest.mjs run'",
            VITEST_OK,
            VITEST_BAD,
        ),
    ] {
        cases.push((command, false, ok, Some(VERIFIED)));
        cases.push((command, false, bad, None));
        cases.push((command, false, "", none));
        cases.push((command, true, ok, none));
    }
    let remote = "ssh host pytest";
    cases.extend([
        // Only the lines of the named runner count.
        (remote, false, CARGO_OK, none),
        (remote, false, CARGO_BAD, none),
        ("ssh host pytest | head -5", false, PYTEST_OK, none),
        ("ssh host pytest &", false, PYTEST_OK, none),
        // Mentions and commands that only read.
        ("echo \"run pytest\"", false, PYTEST_OK, none),
        ("grep -rn pytest .", false, PYTEST_OK, none),
        ("grep -n \"passed\" pytest.log", false, PYTEST_OK, none),
        ("cat out.txt | grep pytest", false, PYTEST_OK, none),
        ("tail -5 log # pytest", false, PYTEST_OK, none),
        (
            "cd app && sed -n 1,9p notes-on pytest",
            false,
            PYTEST_OK,
            none,
        ),
        (
            "gh run view 7 --log | grep 'cargo test'",
            false,
            CARGO_OK,
            none,
        ),
        (
            "gh api repos/a/b/actions/jobs/7/logs | grep -E 'pytest|passed'",
            false,
            PYTEST_OK,
            none,
        ),
        ("cat > run.txt <<'END'\npytest\nEND", false, "", none),
        ("pip install pytest", false, "Successfully installed", none),
        ("which pytest", false, "/usr/bin/pytest", none),
        ("run() { python -m unittest; }", false, "", none),
        ("pip install pytest-cov", false, PYTEST_OK, none),
    ]);
    judge_commands(&cases);
}

#[test]
fn a_cell_of_omp_that_names_a_runner_needs_a_clear_result() {
    let none = unknown(Reason::NoCheckSeen);
    let cases = [
        ("py", "!pytest -q", PYTEST_OK, false, Some(VERIFIED)),
        ("py", "print(sh(\"pytest -q\"))", PYTEST_BAD, false, None),
        (
            "py",
            "subprocess.run([\"pytest\", \"-q\"])",
            PYTEST_OK,
            false,
            Some(VERIFIED),
        ),
        ("py", "sh(\"go test ./...\")", GO_OK, false, Some(VERIFIED)),
        (
            "js",
            "await sh`npx vitest run`",
            VITEST_OK,
            false,
            Some(VERIFIED),
        ),
        ("py", "sh(\"pytest\")", PYTEST_OK, true, Some(none)),
        ("py", "print(\"pytest\")", "pytest", false, Some(none)),
        (
            "py",
            "print(open(\"pytest.log\").read())",
            PYTEST_OK,
            false,
            Some(none),
        ),
    ];
    for (language, code, output, error, expected) in cases {
        let home = TempDir::new().unwrap();
        let mut all = lines(Agent::Omp, "one", &json!({}), &[CODE]);
        all.push(
            json!({"type":"message","timestamp":time(9),"message":{"role":"assistant",
                "content":[{"type":"toolCall","id":"cell","name":"eval",
                    "arguments":{"language":language,"code":code}}]}})
            .to_string(),
        );
        all.push(
            json!({"type":"message","timestamp":time(10),"message":{"role":"toolResult",
                "toolCallId":"cell","toolName":"eval","isError":error,
                "content":[{"type":"text","text":output}]}})
            .to_string(),
        );
        let file = path(home.path(), Agent::Omp, "one");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, all.join("\n") + "\n").unwrap();
        let expected = expected.map_or_else(
            || Summary {
                not_verified: 1,
                ..one(None)
            },
            one,
        );
        assert_eq!(summary(home.path()), expected, "{code}");
    }
}
