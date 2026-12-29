//! Codex saves the history of a session in one of two forms. With paginated history,
//! which is usual since 0.147 for the terminal, since 0.148 for `codex exec` and since
//! 0.151 for the app, a prompt is an item in place of a `user_message` event. Both forms
//! of the same session must give the same numbers.
#![allow(clippy::unwrap_used)]
mod support;

use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

const THREAD: &str = "019b0000-0000-7000-8000-00000000000a";
const SUBAGENT: &str = "019b0000-0000-7000-8000-00000000000b";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Form {
    Legacy,
    Paginated,
}

struct Session {
    form: Form,
    second: u32,
    turn: u32,
    calls: u32,
    total: u64,
    lines: Vec<Value>,
}

impl Session {
    fn new(form: Form, id: &str, source: Value) -> Self {
        let mut session = Self {
            form,
            second: 0,
            turn: 0,
            calls: 0,
            total: 0,
            lines: Vec::new(),
        };
        let mode = if form == Form::Legacy {
            "legacy"
        } else {
            "paginated"
        };
        session.line(
            "session_meta",
            json!({"id": id, "session_id": THREAD, "cwd": "/work/shop", "source": source,
                "history_mode": mode, "cli_version": "0.180.0"}),
        );
        session
    }

    fn line(&mut self, kind: &str, payload: Value) {
        let second = self.second;
        let at = format!(
            "2026-01-10T{:02}:{:02}:{:02}Z",
            10 + second / 3600,
            second / 60 % 60,
            second % 60
        );
        let mut line = json!({"timestamp": at, "type": kind, "payload": payload});
        if self.form == Form::Paginated {
            line["ordinal"] = json!(self.lines.len());
        }
        self.lines.push(line);
    }

    fn event(&mut self, payload: Value) {
        self.line("event_msg", payload);
    }

    /// Only paginated history has items of this kind.
    fn item(&mut self, item: Value) {
        if self.form == Form::Paginated {
            let turn = self.turn_id();
            self.event(
                json!({"type": "item_completed", "thread_id": THREAD, "turn_id": turn, "item": item}),
            );
        }
    }

    fn turn_id(&self) -> String {
        format!("019b0000-0000-7000-8000-{:012}", 100 + self.turn)
    }

    fn start(&mut self) {
        self.turn += 1;
        self.second += 1;
        let turn = self.turn_id();
        self.event(json!({"type": "task_started", "turn_id": turn}));
        self.line(
            "turn_context",
            json!({"turn_id": turn, "cwd": "/work/shop", "model": "gpt-5.4"}),
        );
    }

    fn end(&mut self, kind: &str) {
        self.second += 1;
        let turn = self.turn_id();
        self.event(json!({"type": kind, "turn_id": turn}));
    }

    /// Text that Codex adds itself. It is no prompt in either form.
    fn context(&mut self, role: &str, text: &str) {
        self.line(
            "response_item",
            json!({"type": "message", "role": role,
                "content": [{"type": "input_text", "text": text}]}),
        );
    }

    fn prompt(&mut self, parts: &[&str], image: bool) {
        self.second += 1;
        self.context("user", &parts.concat());
        match self.form {
            Form::Legacy => {
                self.event(
                    json!({"type": "user_message", "message": parts.concat(), "images": []}),
                );
            }
            Form::Paginated => {
                let texts = parts
                    .iter()
                    .map(|text| json!({"type": "text", "text": text, "text_elements": []}));
                let image = image.then(|| json!({"type": "local_image", "path": "/work/a.png"}));
                let content: Vec<_> = image.into_iter().chain(texts).collect();
                self.item(json!({"type": "UserMessage", "id": "message", "content": content}));
            }
        }
    }

    fn call(&mut self, command: &str, code: u8) {
        self.calls += 1;
        self.second += 1;
        let call = format!("call-{}", self.calls);
        self.line(
            "response_item",
            json!({"type": "function_call", "call_id": call, "name": "exec_command",
                "arguments": json!({"cmd": command}).to_string()}),
        );
        self.item(
            json!({"type": "CommandExecution", "id": call, "command": ["bash", "-c", command],
            "status": "completed", "exit_code": code, "aggregated_output": "text"}),
        );
        self.second += 1;
        self.line(
            "response_item",
            json!({"type": "function_call_output", "call_id": call,
                "output": format!("Process exited with code {code}\nOutput:\ntext")}),
        );
    }

    fn response(&mut self) {
        self.total += 1100;
        let turn = self.turn_id();
        let usage = |total: u64| {
            json!({"input_tokens": total / 11 * 10, "cached_input_tokens": 0,
                "output_tokens": total / 11, "total_tokens": total})
        };
        let id = format!("response-{}", self.total);
        self.line(
            "token_usage_record",
            json!({"thread_id": THREAD, "turn_id": turn, "response_id": id, "usage": usage(1100)}),
        );
        self.line(
            "response_item",
            json!({"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "Done"}]}),
        );
        self.item(json!({"type": "AgentMessage", "id": "answer",
            "content": [{"type": "Text", "text": "Done"}]}));
        if self.form == Form::Legacy {
            self.event(json!({"type": "agent_message", "message": "Done"}));
        }
        let total = self.total;
        self.event(json!({"type": "token_count", "info": {
            "total_token_usage": usage(total), "last_token_usage": usage(1100)}}));
    }

    fn compact(&mut self) {
        self.line(
            "compacted",
            json!({"message": "", "replacement_history": []}),
        );
        match self.form {
            Form::Legacy => self.event(json!({"type": "context_compacted"})),
            Form::Paginated => self.item(json!({"type": "ContextCompaction", "id": "compaction"})),
        }
    }

    fn hook_prompt(&mut self) {
        self.context("user", "<hook_prompt>Run the tests</hook_prompt>");
        self.item(json!({"type": "HookPrompt", "id": "hook",
            "fragments": [{"text": "Run the tests", "hookRunId": "run"}]}));
    }

    fn write(&self, home: &Path, id: &str) {
        let folder = home.join(".codex/sessions/2026/01/10");
        fs::create_dir_all(&folder).unwrap();
        let text: String = self.lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(
            folder.join(format!("rollout-2026-01-10T10-00-00-{id}.jsonl")),
            text,
        )
        .unwrap();
    }
}

fn scan(home: &Path) -> Value {
    let output = Command::new(support::gentrail_bin())
        .args(["scan", "--json", "--reviewer", "none"])
        .args(["--as-of", "2026-01-20T00:00:00Z", "--home"])
        .arg(home)
        .env("HOME", home)
        .env("PATH", "")
        .env("GENTRAIL_CREDSTORE", "file")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// A session from a list of steps, which `next` chooses.
fn session(form: Form, mut next: impl FnMut(u32) -> u32) -> Session {
    const TEXTS: [&[&str]; 6] = [
        &["Add a test for the parser"],
        &["No, try again"],
        &["That is wrong. ", "I asked for a small change"],
        &["Continue"],
        &["Add a test for the parser"],
        &[],
    ];
    let mut session = Session::new(form, THREAD, json!("cli"));
    session.context("developer", "<permissions instructions>");
    session.context("user", "<environment_context>");
    for _ in 0..4 + next(8) {
        session.start();
        let text = TEXTS[next(6) as usize];
        session.prompt(text, text.is_empty() || next(4) == 0);
        for _ in 0..next(6) {
            match next(8) {
                0..=3 => {
                    let command =
                        ["cargo test", "cargo build", "git push --force"][next(3) as usize];
                    session.call(command, u8::from(next(3) > 0));
                    session.response();
                }
                // A person can write while Codex works.
                4 => session.prompt(TEXTS[next(6) as usize], false),
                5 => session.compact(),
                6 => session.hook_prompt(),
                _ => session.response(),
            }
        }
        session.response();
        session.end(if next(5) == 0 {
            "turn_aborted"
        } else {
            "task_complete"
        });
    }
    session
}

// Regression: a session with paginated history had 0 tasks, and no correction, repeated
// prompt or rapid abort. A new request also didn't end a run of failures.
#[test]
fn both_forms_of_a_codex_session_give_the_same_scan() {
    let mut signals = [0; 4];
    for seed in 0..12_u32 {
        let build = |form: Form| {
            let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(12_345);
            session(form, move |below| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (state >> 16) % below
            })
        };
        let [legacy, paginated] = [Form::Legacy, Form::Paginated].map(|form| {
            let home = tempfile::tempdir().unwrap();
            build(form).write(home.path(), THREAD);
            scan(home.path())
        });
        let codex = &paginated["codex"];
        let prompts = build(Form::Paginated)
            .lines
            .iter()
            .filter(|line| line["payload"]["item"]["type"] == "UserMessage")
            .count();
        assert_eq!(codex["tasks"], prompts, "seed {seed}");
        assert_eq!(paginated, legacy, "seed {seed}");
        let frustration = &codex["frustration"];
        for (sum, value) in signals.iter_mut().zip([
            &frustration["correction_turns"],
            &frustration["repeated_prompts"],
            &frustration["rapid_aborts"],
            &codex["retry_loops"],
        ]) {
            *sum += value.as_u64().unwrap();
        }
    }
    // The sessions have what the comparison is about.
    assert!(signals.iter().all(|sum| *sum > 0), "{signals:?}");
}

// Regression: a prompt that a file has in both forms must not count as two tasks.
#[test]
fn a_codex_prompt_in_both_forms_counts_once() {
    let event = |text: &str| json!({"type": "user_message", "message": text});
    let item = |text: &str| {
        json!({"type": "item_completed", "item": {"type": "UserMessage",
            "content": [{"type": "text", "text": text}]}})
    };
    let turn = |id: &str| json!({"type": "task_started", "turn_id": id});
    for (name, events, tasks) in [
        ("event, item", vec![event("a"), item("a")], 1),
        ("item, event", vec![item("a"), event("a")], 1),
        (
            "twice in both forms",
            vec![event("a"), item("a"), event("a"), item("a")],
            2,
        ),
        (
            "all events, then all items",
            vec![
                event("a"),
                event("b"),
                event("a"),
                item("a"),
                item("b"),
                item("a"),
            ],
            3,
        ),
        ("different texts", vec![event("a"), item("b")], 2),
        ("the same text twice", vec![item("a"), item("a")], 2),
        (
            "a part of an unknown shape",
            vec![
                event("a"),
                json!({"type": "item_completed", "item": {"type": "UserMessage",
                    "content": [{"type": "new", "text": 1, "name": []}, {"type": "text", "text": "a"}]}}),
            ],
            1,
        ),
        (
            "the other form in the next turn",
            vec![event("a"), turn("two"), item("a")],
            2,
        ),
        (
            "other items",
            vec![
                json!({"type": "item_completed", "item": {"type": "AgentMessage", "content": []}}),
                json!({"type": "item_completed", "item": {"type": "HookPrompt", "fragments": []}}),
                json!({"type": "item_completed"}),
                json!({"type": "item_completed", "item": "UserMessage"}),
            ],
            0,
        ),
        // A person can send only an image.
        (
            "content that can't be read",
            vec![json!({"type": "item_completed", "item": {"type": "UserMessage", "content": 1}})],
            1,
        ),
    ] {
        let mut session = Session::new(Form::Paginated, THREAD, json!("cli"));
        session.start();
        for event in events {
            session.event(event);
        }
        let home = tempfile::tempdir().unwrap();
        session.write(home.path(), THREAD);
        assert_eq!(scan(home.path())["codex"]["tasks"], tasks, "{name}");

        // A scan can come between any two lines.
        let home = tempfile::tempdir().unwrap();
        let all = std::mem::take(&mut session.lines);
        let mut last = Value::Null;
        for line in all {
            session.lines.push(line);
            session.write(home.path(), THREAD);
            last = scan(home.path());
        }
        assert_eq!(last["codex"]["tasks"], tasks, "{name}, one line at a time");
    }
}

// Regression: only the main session has the requests of a person. The first message of a
// subagent comes from the agent.
#[test]
fn the_prompt_of_a_codex_subagent_is_no_task_in_either_form() {
    for form in [Form::Legacy, Form::Paginated] {
        let home = tempfile::tempdir().unwrap();
        let mut main = Session::new(form, THREAD, json!("cli"));
        main.start();
        main.prompt(&["Review the change"], false);
        main.response();
        main.write(home.path(), THREAD);
        let source =
            json!({"subagent": {"thread_spawn": {"parent_thread_id": THREAD, "depth": 1}}});
        let mut sub = Session::new(form, SUBAGENT, source);
        sub.turn = 10;
        sub.start();
        sub.prompt(&["Read the tests"], false);
        sub.call("cargo test", 0);
        sub.response();
        sub.write(home.path(), SUBAGENT);
        let report = scan(home.path());
        assert_eq!(report["codex"]["tasks"], 1, "{form:?}");
        assert_eq!(report["codex"]["tool_calls"], 1, "{form:?}");
    }
}

// Regression: Codex can rewrite one of two related files with the prompts as items. The
// prompts that a fork copied must still count once.
#[test]
fn a_fork_and_its_original_in_different_forms_count_a_prompt_once() {
    let shared = |session: &mut Session| {
        for text in ["Add a test", "Now the docs", "Now the docs"] {
            session.start();
            session.prompt(&[text], false);
            session.prompt(&["Go on"], false);
            session.call("cargo test", 0);
            session.response();
            session.end("task_complete");
        }
    };
    for original in [Form::Legacy, Form::Paginated] {
        for fork in [Form::Legacy, Form::Paginated] {
            let home = tempfile::tempdir().unwrap();
            let mut main = Session::new(original, THREAD, json!("cli"));
            shared(&mut main);
            main.write(home.path(), THREAD);
            let mut copy = Session::new(fork, SUBAGENT, json!("cli"));
            copy.lines[0]["payload"]["forked_from_id"] = json!(THREAD);
            // The copied lines have the time of the fork.
            copy.second = 600;
            shared(&mut copy);
            copy.second = 1200;
            copy.start();
            copy.prompt(&["Something else"], false);
            copy.response();
            copy.write(home.path(), SUBAGENT);
            let report = scan(home.path());
            assert_eq!(report["codex"]["tasks"], 7, "{original:?}, {fork:?}");
            assert_eq!(report["codex"]["tool_calls"], 3, "{original:?}, {fork:?}");
        }
    }
}
