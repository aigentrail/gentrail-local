//! Which results of a check let the trust rule pack allow `git push`.
mod support;
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CARGO_PASS: &str = "running 1 test\ntest test_failed_login ... ok\n\n\
    test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured\n";
const CARGO_FAIL: &str = "test a ... FAILED\n\nfailures:\n    a\n\n\
    test result: FAILED. 0 passed; 1 failed; 0 ignored\n";

fn gentrail(home: &Path, arguments: &[&str], input: &[u8]) -> TestResult<Output> {
    let mut child = Command::new(support::gentrail_bin())
        .current_dir(home)
        .env("HOME", home)
        .env("GENTRAIL_CREDSTORE", "file")
        .env("PATH", "")
        .args(arguments)
        .args(["--home", home.to_str().ok_or("home")?])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(input)?;
    Ok(child.wait_with_output()?)
}

#[derive(Clone)]
struct Call {
    command: String,
    event: &'static str,
    response: Value,
    codex: bool,
}

/// Claude Code reports exit status 0 by the event and gives no exit code.
fn claude(command: &str, stdout: &str) -> Call {
    Call {
        command: command.to_owned(),
        event: "PostToolUse",
        response: json!({"stdout": stdout, "stderr": "", "interrupted": false}),
        codex: false,
    }
}

fn failed(command: &str) -> Call {
    Call {
        event: "PostToolUseFailure",
        ..claude(command, "")
    }
}

/// Codex answers with the output text.
fn codex(command: &str, text: &str) -> Call {
    Call {
        response: json!(text),
        codex: true,
        ..claude(command, "")
    }
}

struct Session {
    home: TempDir,
}

impl Session {
    fn edited() -> TestResult<Self> {
        let session = Self {
            home: TempDir::new()?,
        };
        let install = gentrail(
            session.home.path(),
            &[
                "rules",
                "install-pack",
                "--pack",
                "trust",
                "--scope",
                "user",
            ],
            b"",
        )?;
        assert!(install.status.success());
        session.edit()?;
        Ok(session)
    }

    fn hook(&self, payload: &Value, codex: bool) -> TestResult<Output> {
        let mut arguments = vec!["hook", "--mode", "enforce", "--scope", "user"];
        if codex {
            arguments.extend(["--agent", "codex"]);
        }
        gentrail(self.home.path(), &arguments, payload.to_string().as_bytes())
    }

    fn edit(&self) -> TestResult {
        self.hook(
            &json!({"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Edit",
                "tool_input":{"file_path":"/repo/a.rs"}}),
            false,
        )?;
        Ok(())
    }

    fn run(&self, call: &Call) -> TestResult {
        let input = json!({"command": call.command});
        self.hook(
            &json!({"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Bash",
                "tool_input":input}),
            call.codex,
        )?;
        self.hook(
            &json!({"hook_event_name":call.event,"session_id":"s","tool_name":"Bash",
                "tool_input":input,"tool_response":call.response}),
            call.codex,
        )?;
        Ok(())
    }

    fn push(&self) -> TestResult<Output> {
        self.hook(
            &json!({"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Bash",
                "tool_input":{"command":"git push origin feature"}}),
            false,
        )
    }
}

fn check(cases: &[(Call, bool)]) -> TestResult {
    let mut wrong = Vec::new();
    for (call, verified) in cases {
        let session = Session::edited()?;
        session.run(call)?;
        let allowed = session.push()?.status.code() == Some(0);
        if allowed != *verified {
            wrong.push(format!(
                "{:?} {}: push {}",
                call.command,
                call.response,
                if allowed { "allowed" } else { "blocked" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

// Integration: the exit status that Claude Code reports counts only when it is
// the check's own. Otherwise the output decides.
#[test]
fn claude_code_results() -> TestResult {
    let quiet = |command| (claude(command, ""), false);
    let seen = |command| (claude(command, ""), true);
    let pass = |command, out| (claude(command, out), true);
    let fail = |command, out| (claude(command, out), false);
    let mut cases = vec![
        (failed("cargo test"), false),
        seen("cargo test"),
        seen("cd sub && cargo test"),
        seen("cargo test && echo done"),
        seen("cargo build && cargo test"),
        seen("cargo test;"),
        seen("cargo test # | tail"),
        seen("cargo test 2>&1"),
        seen("cargo test &> log.txt"),
        seen("cargo test &&\n  echo done"),
        seen("cargo test \\\n  --workspace"),
        seen("pytest -k 'a | b'"),
        seen("echo 'x; y' && cargo test"),
        seen("echo start; cargo test"),
        seen("cat input | cargo test"),
        seen("bash -c 'cargo test'"),
        seen("nix develop -c cargo test"),
        seen("nix develop --command bash -c 'export A=1; cargo test'"),
        seen("env RUST_LOG=debug cargo test"),
        seen("time cargo test"),
        seen("cargo build"),
        seen("eslint ."),
        seen("pnpm build"),
        seen("cat > x <<'EOF'\ncargo test | tail\nEOF\ncargo test"),
        seen("set -o pipefail; cargo test | tail -5"),
        seen("set -euo pipefail\ncargo test 2>&1 | tail -5"),
        seen("bash -c 'set -o pipefail; cargo test | tail -5'"),
        quiet("cargo test | tail -5"),
        quiet("cargo test || true"),
        quiet("true || cargo test"),
        quiet("cargo test; echo done"),
        quiet("cargo test\necho done"),
        quiet("cargo test & echo done"),
        quiet("cargo test |& tail"),
        quiet("cargo test 2>&1 | tail -20"),
        quiet("bash -c 'cargo test' | tail"),
        quiet("bash -c 'cargo test; echo done'"),
        quiet("nix develop -c bash -c 'cargo test | tail'"),
        quiet("env A=1 time cargo test | cat"),
        quiet("set -o pipefail; cargo test; echo done"),
        quiet("set +o pipefail; cargo test | tail"),
        quiet("(cargo test) || true"),
        quiet("if cargo test; then echo ok; fi"),
        quiet("cargo build 2>&1 | tail"),
        quiet("cat <<EOF\ncargo test\nEOF"),
        pass("cargo test 2>&1 | tail -20", CARGO_PASS),
        pass("cargo test || true", CARGO_PASS),
        pass("go test ./... | tail", "ok  \texample.test/a\t0.21s\n"),
        pass("go test ./... | tail", "ok  \texample.test/a\t(cached)\n"),
        pass("pytest -q | tail -3", "3 passed, 1 warning in 0.12s\n"),
        pass(
            "pytest | tail",
            "\u{1b}[32m===== \u{1b}[1m2 passed\u{1b}[0m in 1.00s =====\u{1b}[0m\n",
        ),
        pass("npx true; jest | tail", "Tests:       5 passed, 5 total\n"),
        pass(
            "vitest run | tail",
            " Test Files  1 passed (1)\n      Tests  5 passed (5)\n",
        ),
        pass("make test | tail", CARGO_PASS),
        pass(
            "cargo nextest run | tail",
            "     Summary [   0.5s] 2 tests run: 2 passed, 0 skipped\n",
        ),
        fail("cargo test | tail -5", CARGO_FAIL),
        fail("cargo test || true", CARGO_FAIL),
        fail("cargo test; echo done", CARGO_FAIL),
        fail("cargo test | tail; cargo build", CARGO_FAIL),
        fail(
            "cargo test | tail",
            "error: could not compile `a` (lib) due to 1 error\n",
        ),
        fail("cargo test | head -5", CARGO_PASS),
        fail(
            "go test ./... | tail",
            "--- FAIL: TestA (0.00s)\nFAIL\nok  \tb\t0.1s\n",
        ),
        fail(
            "pytest | tail",
            "FAILED t.py::test_a - x\n== 1 failed, 2 passed in 0.10s ==\n",
        ),
        fail("pytest | tail", "==== 2 passed, 1 error in 0.10s ====\n"),
        fail("jest | tail", "Tests:       1 failed, 4 passed, 5 total\n"),
        fail("vitest | tail", "      Tests  1 failed | 4 passed (5)\n"),
        fail(
            "cargo nextest run | tail",
            "Summary [ 1s] 2 tests run: 1 passed, 1 failed\n",
        ),
        fail("cargo test | tail", "cut in the middle: 3 passed"),
        fail("pytest | tail", CARGO_PASS),
        fail("cargo test; echo \"Exit code: $?\"", "Exit code: 1\n"),
    ];
    // A command that is still running has no result.
    let mut background = claude("cargo test", "");
    background.response = json!({"stdout":"","stderr":"","backgroundTaskId":"b1"});
    cases.push((background, false));
    // Cargo writes its error to stderr, which a pipe doesn't take.
    let mut stderr = claude("cargo test | tail", CARGO_PASS);
    stderr.response["stderr"] = json!("error: test failed, to rerun pass `--lib`\n");
    cases.push((stderr, false));
    check(&cases)
}

// Integration: Codex gives no exit status, so the output text decides.
#[test]
fn codex_text_results() -> TestResult {
    let header = |code: i32, out: &str| format!("Exit code: {code}\nOutput:\n{out}");
    check(&[
        (codex("cargo test", CARGO_PASS), true),
        (codex("cargo test 2>&1 | tail -20", CARGO_PASS), true),
        (codex("cargo test", CARGO_FAIL), false),
        (codex("cargo test", ""), true),
        (codex("cargo test", &header(1, CARGO_FAIL)), false),
        (codex("cargo build", &header(1, "")), false),
        (codex("cargo build", &header(0, "")), true),
        (codex("cargo build", ""), true),
        (codex("cargo test | tail", &header(0, "")), false),
        (codex("cargo build", "Output:\nExit code: 0\n"), true),
        (
            codex("cargo test", "Process exited with code 101\nOutput:\n"),
            false,
        ),
    ])?;
    // A check that runs alone always counts, whatever it prints.
    let mut cases = Vec::new();
    for command in ["tsc", "eslint .", "cargo build", "make test"] {
        cases.push((codex(command, "done\n"), true));
        cases.push((codex(&format!("{command} | tail"), "done\n"), false));
    }
    cases.extend([
        (codex("tsc", "src/a.ts(3,5): error TS2322: no\n"), false),
        (codex("tsc", "src/a.ts:3:5 - error TS2322: no\n"), false),
        (
            codex("tsc", "error TS18003: No inputs were found.\n"),
            false,
        ),
        (
            codex("eslint .", "\u{2716} 3 problems (3 errors, 0 warnings)\n"),
            false,
        ),
        (
            codex("eslint .", "\u{2716} 2 problems (0 errors, 2 warnings)\n"),
            true,
        ),
        (
            codex("cargo test", "Process running with session ID 4\nOutput:\n"),
            false,
        ),
    ]);
    check(&cases)?;
    // An agent that isn't named but answers with text is read the same way.
    let text = |out: &str| {
        let mut call = claude("cargo test", "");
        call.response = json!(out);
        call
    };
    check(&[
        (
            text("Exit code: 1\nOutput:\ntest result: FAILED. 0 passed; 1 failed"),
            false,
        ),
        (text("test result: FAILED. 0 passed; 1 failed"), false),
        (text(CARGO_PASS), true),
    ])
}

// Integration: a failed run after a passed one leaves the state as a plain
// failed test does, whether its status is hidden or not. An edit resets it.
#[test]
fn a_hidden_failure_counts_like_a_plain_one() -> TestResult {
    for failure in [
        failed("cargo test"),
        claude("cargo test | tail", CARGO_FAIL),
    ] {
        let session = Session::edited()?;
        session.run(&claude("cargo test", ""))?;
        session.run(&failure)?;
        assert_eq!(session.push()?.status.code(), Some(0));
        session.edit()?;
        session.run(&failure)?;
        let blocked = session.push()?;
        assert_eq!(blocked.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&blocked.stderr).contains("Run it alone"));
    }
    // A hidden failure counts in the retry loop.
    let session = Session::edited()?;
    let hidden = claude("cargo test | tail", CARGO_FAIL);
    session.run(&hidden)?;
    session.run(&hidden)?;
    let warned = session.hook(
        &json!({"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Bash",
            "tool_input":{"command":"cargo test | tail"}}),
        false,
    )?;
    assert!(String::from_utf8_lossy(&warned.stderr).contains("failed twice"));
    Ok(())
}

// Integration: `node --test` is a test for the hooks too.
#[test]
fn node_test_runs_count() -> TestResult {
    check(&[
        (claude("node --test", ""), true),
        (claude("node --import tsx --test tests/", ""), true),
        (
            claude("node --test | tail -9", "# pass 2\n# fail 0\n"),
            true,
        ),
        (
            claude("node --test | tail -9", "# pass 1\n# fail 1\n"),
            false,
        ),
        (claude("node server.js --test", ""), false),
        (claude("node node_modules/vitest/vitest.mjs run", ""), true),
    ])
}
