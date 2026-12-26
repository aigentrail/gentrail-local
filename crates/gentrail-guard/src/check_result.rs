//! Whether a check passed, from what a result hook or a history record gives.
//! The exit status of `cargo test | tail` is the one of `tail`, so the result
//! of such a check is read from the output. Nothing here is stored.
use gentrail_core::shell::{
    Token, Unwrapped, basename, segment_is_verify, shell_tokens, unwrap_wrappers,
};
use serde_json::Value;

const UNWRAP_DEPTH_MAX: u8 = 4;
const COMPOUND: [&str; 9] = [
    "if", "while", "until", "for", "case", "then", "do", "!", "{",
];

/// A finished tool call.
#[derive(Debug, Default)]
pub struct Finished {
    failed: bool,
    /// The agent says that the command ended with status 0.
    exit_zero: bool,
    /// The command still runs in the background, or was interrupted.
    unfinished: bool,
    text: String,
}

impl Finished {
    /// From the result hook. Codex, and any agent that answers with text only,
    /// gives no exit status.
    #[must_use]
    pub fn hook(event_failed: bool, codex: bool, input: &Value, response: &Value) -> Self {
        let failed = event_failed || gentrail_saas::saas::tool_failed(response);
        let code = ["exit_code", "exitCode"]
            .iter()
            .any(|key| response[key].is_i64() || response["metadata"][key].is_i64());
        let text_only = codex || response.is_string() || response.is_array();
        let unfinished = input["run_in_background"] == true
            || response["backgroundTaskId"].is_string()
            || response["interrupted"] == true;
        Self {
            failed,
            exit_zero: !failed && !unfinished && (code || !text_only),
            unfinished,
            text: output_text(response),
        }
    }

    /// From a history record.
    #[must_use]
    pub fn history(failed: bool, codex: bool, input: &Value, output: &Value) -> Self {
        let unfinished = input["run_in_background"] == true;
        Self {
            failed,
            exit_zero: !failed && !unfinished && !codex,
            unfinished,
            text: output_text(output),
        }
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
}

fn output_text(response: &Value) -> String {
    fn add(value: &Value, out: &mut String) {
        match value {
            Value::String(text) => {
                out.push_str(text);
                out.push('\n');
            }
            Value::Array(items) => items.iter().for_each(|item| add(&item["text"], out)),
            _ => {}
        }
    }
    let mut out = String::new();
    add(response, &mut out);
    for key in ["stdout", "stderr", "output", "text", "content"] {
        add(&response[key], &mut out);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Passed,
    Failed,
    Unknown,
}

/// The result of a command that holds a check.
pub(crate) fn outcome(command: &str, finished: &Finished) -> Outcome {
    if finished.failed {
        return Outcome::Failed;
    }
    let mut checks = Vec::new();
    collect(command, 0, Context::default(), &mut checks);
    if checks.is_empty() {
        return Outcome::Unknown;
    }
    let text = without_colors(&finished.text);
    let exit_zero = finished.exit_zero || header_code(&text) == Some(0);
    // An exit status that is the check's own needs no look at the output.
    if exit_zero && checks.iter().all(|check| check.own_status) {
        return Outcome::Passed;
    }
    let lines = || text.split(['\n', '\r']).map(str::trim_end);
    if lines().any(|line| exit_code(line).is_some_and(|code| code != 0) || failure_line(line)) {
        return Outcome::Failed;
    }
    // Codex answers so while the command goes on.
    if finished.unfinished
        || header(&text)
            .lines()
            .any(|line| line.starts_with("Process running with session ID "))
    {
        return Outcome::Unknown;
    }
    // A check that nothing hides passed unless we can read that it failed, also
    // when the agent gives no exit status. So running it alone always counts.
    let passed = checks.iter().any(|check| {
        check.own_status || (!check.cut && lines().any(|line| pass_line(check.runner, line)))
    });
    if passed {
        Outcome::Passed
    } else {
        Outcome::Unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Runner {
    Cargo,
    Go,
    Pytest,
    Js,
    /// A script such as `make test`, which can start any of them.
    Script,
    /// A build, a lint or a runner whose output isn't read.
    Other,
}

struct Check {
    runner: Runner,
    /// Nothing after the check can change the exit status.
    own_status: bool,
    /// `head` drops the end of the output, where a later failure shows.
    cut: bool,
}

#[derive(Clone, Copy)]
struct Context {
    own_status: bool,
    cut: bool,
    pipefail: bool,
}

impl Default for Context {
    fn default() -> Self {
        Self {
            own_status: true,
            cut: false,
            pipefail: false,
        }
    }
}

/// Simple commands, each with the operator that follows it.
fn segments(command: &str) -> Vec<(Vec<Token>, Option<String>)> {
    let mut segments: Vec<(Vec<Token>, Option<String>)> = Vec::new();
    let mut words = Vec::new();
    for token in shell_tokens(command, true) {
        if !token.operator {
            words.push(token);
        } else if !words.is_empty() {
            segments.push((std::mem::take(&mut words), Some(token.text)));
        }
        // An operator with no words is a line break after another operator.
    }
    if !words.is_empty() {
        segments.push((words, None));
    } else if let Some((_, after)) = segments.last_mut()
        && matches!(after.as_deref(), Some(";" | "\n"))
    {
        *after = None;
    }
    segments
}

fn collect(command: &str, depth: u8, context: Context, out: &mut Vec<Check>) {
    if depth >= UNWRAP_DEPTH_MAX || out.len() >= 64 {
        return;
    }
    let segments = segments(command);
    // A group or a condition can change the status in ways we don't follow.
    let compound = segments.iter().any(|(words, _)| {
        words.first().is_some_and(|first| {
            !first.quoted
                && (first.text.starts_with('(') || COMPOUND.contains(&first.text.as_str()))
        })
    });
    let words: Vec<Vec<String>> = segments
        .iter()
        .map(|(words, _)| words.iter().map(|word| word.text.clone()).collect())
        .collect();
    let mut pipefail = context.pipefail;
    // After `||`, the check may not run at all.
    let mut skippable = false;
    for (index, segment) in words.iter().enumerate() {
        set_pipefail(segment, &mut pipefail);
        let mut at = index;
        while pipefail && segments.get(at).and_then(|s| s.1.as_deref()) == Some("|") {
            at += 1;
        }
        while segments.get(at).and_then(|s| s.1.as_deref()) == Some("&&") {
            at += 1;
            while segments.get(at).and_then(|s| s.1.as_deref()) == Some("|") {
                at += 1;
            }
        }
        let next = Context {
            own_status: context.own_status
                && !compound
                && !skippable
                && segments.get(at).is_none_or(|s| s.1.is_none()),
            cut: context.cut
                || words[index + 1..]
                    .iter()
                    .any(|w| w.first().is_some_and(|w| basename(w) == "head")),
            // A new shell doesn't take the option over.
            pipefail: false,
        };
        match segments[index].1.as_deref() {
            Some("||") => skippable = true,
            Some(";" | "\n" | "&") => skippable = false,
            _ => {}
        }
        match unwrap_wrappers(segment) {
            Unwrapped::Script(script) => collect(script, depth + 1, next, out),
            Unwrapped::Words(plain) => {
                if segment_is_verify(plain) || is_package_build(plain) {
                    out.push(Check {
                        runner: runner(plain),
                        own_status: next.own_status,
                        cut: next.cut,
                    });
                }
            }
        }
    }
}

/// `set -o pipefail` and `set -euo pipefail`.
fn set_pipefail(words: &[String], pipefail: &mut bool) {
    if let [set, options @ ..] = words
        && set == "set"
    {
        for pair in options.windows(2) {
            if pair[1] == "pipefail" && pair[0].ends_with('o') {
                *pipefail = pair[0].starts_with('-');
            }
        }
    }
}

fn is_package_build(words: &[String]) -> bool {
    matches!(words, [program, build, ..]
        if matches!(basename(program), "npm" | "pnpm") && build == "build")
}

fn runner(words: &[String]) -> Runner {
    let word = |at: usize| words.get(at).map(String::as_str);
    match words.first().map_or("", |first| basename(first)) {
        "cargo" if matches!(word(1), Some("test" | "nextest")) => Runner::Cargo,
        "go" if word(1) == Some("test") => Runner::Go,
        "pytest" => Runner::Pytest,
        "python" | "python3" if word(2) == Some("pytest") => Runner::Pytest,
        "jest" | "vitest" => Runner::Js,
        "npm" | "pnpm" | "yarn" | "bun" if word(1) == Some("test") || word(2) == Some("test") => {
            Runner::Script
        }
        "make" | "just" if matches!(word(1), Some("test" | "check" | "ci" | "verify")) => {
            Runner::Script
        }
        _ => Runner::Other,
    }
}

fn without_colors(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if chars.next() == Some('[') {
            // A control sequence ends with a letter or a symbol from `@` to `~`.
            chars.find(|c| matches!(c, '@'..='~'));
        }
    }
    out
}

/// `Exit code: N`, or the line that Codex writes for a command.
fn exit_code(line: &str) -> Option<i64> {
    line.strip_prefix("Exit code: ")
        .or_else(|| line.strip_prefix("Process exited with code "))?
        .parse()
        .ok()
}

/// The exit code above the output of a text answer. The output itself can
/// print anything.
fn header_code(text: &str) -> Option<i64> {
    header(text).lines().find_map(exit_code)
}

fn header(text: &str) -> &str {
    text.split_once("\nOutput:")
        .map_or_else(|| text.lines().next().unwrap_or_default(), |(head, _)| head)
}

/// Whether `line` counts more than zero of `what`, as in `1 failed`.
fn counts(line: &str, what: &str) -> bool {
    let mut number = 0_u64;
    line.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .any(|word| {
            let found = number > 0 && word == what;
            number = word.parse().unwrap_or(0);
            found
        })
}

/// A tsc error, such as `a.ts(1,2): error TS2322: ...`.
fn tsc_error(line: &str) -> bool {
    line.split_once("error TS").is_some_and(|(before, after)| {
        (before.is_empty() || before.ends_with("): ") || before.ends_with(" - "))
            && after
                .split_once(':')
                .is_some_and(|(code, _)| code.parse::<u32>().is_ok())
    })
}

/// The eslint total with errors, such as `3 problems (2 errors, 1 warning)`.
fn eslint_errors(line: &str) -> bool {
    line.trim_start_matches(['\u{2716}', ' '])
        .split_once(" (")
        .is_some_and(|(total, by_kind)| {
            (counts(total, "problems") || counts(total, "problem"))
                && (counts(by_kind, "errors") || counts(by_kind, "error"))
        })
}

/// The last line of a pytest run, such as `== 1 failed, 2 passed in 0.1s ==`.
fn pytest_summary(line: &str) -> Option<&str> {
    let line = line.trim_matches(['=', ' ']);
    let (counted, time) = line.rsplit_once(" in ")?;
    let seconds = time.split_whitespace().next()?.strip_suffix('s')?;
    (counted.starts_with(|c: char| c.is_ascii_digit()) && seconds.parse::<f64>().is_ok())
        .then_some(counted)
}

/// The counts of jest (`Tests: 1 failed, 2 total`) and vitest
/// (`Tests  2 passed (2)`).
fn js_summary(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let counted = ["Tests:", "Tests ", "Test Suites:", "Test Files "]
        .iter()
        .find_map(|label| line.strip_prefix(label))?
        .trim_start();
    (counted.starts_with(|c: char| c.is_ascii_digit())
        && (counted.ends_with(" total") || counted.ends_with(')')))
    .then_some(counted)
}

/// The summary of nextest, such as `Summary [ 1.0s] 2 tests run: 2 passed`.
fn nextest_summary(line: &str) -> Option<(&str, &str)> {
    let (_, rest) = line
        .trim_start()
        .strip_prefix("Summary [")?
        .split_once(']')?;
    let (run, counted) = rest.split_once(" run: ")?;
    Some((run.split_whitespace().next()?, counted))
}

fn failure_line(line: &str) -> bool {
    let go = line.starts_with("--- FAIL")
        || line == "FAIL"
        || line.starts_with("FAIL\t")
        || line.starts_with("FAIL ")
        || line.starts_with("panic: ");
    let cargo = line.starts_with("test result: FAILED")
        || line.starts_with("error[E")
        || (line.starts_with("error: ")
            && [
                "test failed",
                "test run failed",
                "could not compile",
                "failed:",
            ]
            .iter()
            .any(|end| line.contains(end)))
        || nextest_summary(line).is_some_and(|(_, c)| counts(c, "failed") || counts(c, "timed"));
    let pytest = (line.starts_with("FAILED ") || line.starts_with("ERROR "))
        && (line.contains("::") || line.contains(".py"))
        || pytest_summary(line)
            .is_some_and(|c| counts(c, "failed") || counts(c, "error") || counts(c, "errors"));
    let trimmed = line.trim_start();
    let js = trimmed.starts_with("FAIL  ")
        || js_summary(line).is_some_and(|c| counts(c, "failed"))
        || trimmed.starts_with("Errors ") && counts(trimmed, "error");
    go || cargo || pytest || js || tsc_error(line) || eslint_errors(line)
}

fn pass_line(runner: Runner, line: &str) -> bool {
    let cargo = || {
        line.starts_with("test result: ok.")
            // `1/3 tests run` is a run that stopped early.
            || nextest_summary(line)
                .is_some_and(|(run, c)| !run.contains('/') && counts(c, "passed"))
    };
    let go = || {
        let mut words = line.split_whitespace();
        (line.starts_with("ok ") || line.starts_with("ok\t"))
            && words.nth(2).is_some_and(|time| {
                time == "(cached)"
                    || time
                        .strip_suffix('s')
                        .is_some_and(|s| s.parse::<f64>().is_ok())
            })
    };
    let pytest = || pytest_summary(line).is_some_and(|c| counts(c, "passed"));
    let js = || {
        js_summary(line).is_some_and(|c| counts(c, "passed"))
            && line.trim_start().starts_with("Tests")
    };
    match runner {
        Runner::Cargo => cargo(),
        Runner::Go => go(),
        Runner::Pytest => pytest(),
        Runner::Js => js(),
        Runner::Script => cargo() || go() || pytest() || js(),
        Runner::Other => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hegel::{TestCase, generators as gs};
    use serde_json::json;

    #[hegel::test]
    fn a_hidden_status_never_passes_a_check_on_its_own(tc: TestCase) {
        let check = tc.draw(gs::sampled_from(vec![
            "cargo test",
            "go test ./...",
            "pytest",
            "npm test",
            "cargo build",
        ]));
        let after = tc.draw(gs::sampled_from(vec![
            " | tail -5",
            " || true",
            "; echo done",
            " &",
            "\necho done",
            " 2>&1 | grep x",
        ]));
        // Output without a summary line of a runner says nothing.
        let noise = tc.draw(gs::sampled_from(vec![
            "",
            "done",
            "test test_failed_login ... ok",
            "0 failed",
            "tests/a.py::test_error PASSED",
        ]));
        let claude = Finished::hook(false, false, &json!({}), &json!({"stdout": noise}));
        let codex = Finished::hook(false, true, &json!({}), &json!(noise));
        let command = format!("{check}{after}");
        for finished in [claude, codex] {
            assert_eq!(outcome(&command, &finished), Outcome::Unknown, "{command}");
            assert_eq!(outcome(check, &finished), Outcome::Passed, "{check}");
        }
    }

    #[hegel::test]
    fn a_failure_line_wins_over_every_pass_line(tc: TestCase) {
        let pass = [
            "test result: ok. 2 passed; 0 failed; 0 ignored",
            "ok  \texample.test/a\t0.2s",
            "===== 3 passed in 0.10s =====",
            "Tests:       2 passed, 2 total",
        ];
        let fail = [
            "test result: FAILED. 0 passed; 1 failed",
            "--- FAIL: TestA (0.00s)",
            "==== 1 failed, 2 passed in 0.10s ====",
            "      Tests  1 failed | 4 passed (5)",
            "Exit code: 1",
        ];
        let mut lines = tc.draw(gs::vecs(gs::sampled_from(pass.to_vec())).max_size(4));
        let at = tc.draw(gs::integers::<usize>().max_value(lines.len()));
        lines.insert(at, tc.draw(gs::sampled_from(fail.to_vec())));
        let text = Value::String(lines.join("\n"));
        let finished = Finished::hook(false, true, &json!({}), &text);
        assert_eq!(outcome("make test | tail", &finished), Outcome::Failed);
    }
}
