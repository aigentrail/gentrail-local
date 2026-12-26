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
    /// A call to a subagent.
    Task,
    Damaged,
}

use Step::{Damaged, Edit, Fail, FailedEdit, Lost, Missing, Run, Task};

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
