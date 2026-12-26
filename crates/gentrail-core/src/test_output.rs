//! What the summary of a test runner says, read from the output of a command.
//! The hooks and the scan use it when another command sets the exit status.
use crate::shell::{CheckKind, basename, check_kind};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Runner {
    Cargo,
    Go,
    Pytest,
    Js,
    /// A script such as `make test`, which can start any of them.
    Script,
    /// A build, a lint or a runner whose output isn't read.
    #[default]
    Other,
}

#[must_use]
pub fn runner(words: &[String]) -> Runner {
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
        // Such as `scripts/test.sh` or `npm run test:unit`.
        _ if check_kind(words) == Some(CheckKind::Test) => Runner::Script,
        _ => Runner::Other,
    }
}

/// The text without terminal colors, borrowed when it has none.
#[must_use]
pub fn without_colors(text: &str) -> Cow<'_, str> {
    if !text.contains('\u{1b}') {
        return Cow::Borrowed(text);
    }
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
    Cow::Owned(out)
}

/// The lines of an output, also those that a progress bar rewrote.
pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r']).map(str::trim_end)
}

/// Whether the output shows that a check failed. It wins over every pass line.
#[must_use]
pub fn shows_failure(text: &str) -> bool {
    lines(text).any(failure_line) || bun_ran(text) && bun_total(text, "fail")
}

/// Whether the output has the pass line of this runner.
#[must_use]
pub fn shows_pass(runner: Runner, text: &str) -> bool {
    lines(text).any(|line| pass_line(runner, line))
        // `bun test` is a script, and it says it over several lines.
        || runner == Runner::Script
            && bun_ran(text)
            && bun_total(text, "pass")
            && !bun_total(text, "error")
            && !bun_total(text, "errors")
}

/// The last line of `bun test`, such as `Ran 12 tests across 3 files. [45ms]`.
/// Its counts above mean nothing without it.
fn bun_ran(text: &str) -> bool {
    lines(text).any(|line| {
        line.strip_prefix("Ran ")
            .and_then(|rest| rest.split_once(" test"))
            .is_some_and(|(total, rest)| {
                total.parse::<u64>().is_ok() && rest.contains(" across ") && rest.contains(" file")
            })
    })
}

/// Whether bun counts more than zero of `what`, on a line such as ` 12 pass`.
fn bun_total(text: &str, what: &str) -> bool {
    lines(text).any(|line| {
        line.trim_start()
            .split_once(' ')
            .is_some_and(|(total, kind)| {
                kind == what && total.parse::<u64>().is_ok_and(|total| total > 0)
            })
    })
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
