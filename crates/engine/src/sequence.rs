//! Per-session operation sequence detector for retry, recovery, and workflow patterns.
use crate::taxonomy::{Operation, Pattern, TestEnvironment};
use crate::test_signal::ExactTest;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Sequence {
    workflow: Workflow,
    failed: Option<FailedRun>,
    failed_tests: Option<([u8; 32], u32, Option<ExactTest>)>,
    large_output: Option<(Operation, [u8; 32], [u8; 32])>,
    /// Failures in a row of one tool with one input. This is the only count of
    /// them: the total of retry loops and the suggestion both come from it. Another
    /// call ends the run, and so does a success or a result that says neither. What
    /// is no proof of another call doesn't: a new request, a note, or a line that
    /// can't be read or has no date.
    #[serde(default)]
    identical: Option<([u8; 32], u32)>,
    pub(crate) matches: Vec<Pattern>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct FailedRun {
    operation: Operation,
    signature: [u8; 32],
    attempts: u32,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
enum Workflow {
    #[default]
    Idle,
    Read,
    Edited,
    Generated,
    Formatted,
}

impl Sequence {
    pub(crate) fn correction(&mut self, text: &str) {
        let text = text.to_ascii_lowercase();
        for (pattern, terms) in [
            (
                Pattern::Tests,
                &["test", "tests", "verify", "verification"][..],
            ),
            (
                Pattern::Formatting,
                &["format", "formatting", "lint", "linting"][..],
            ),
            (
                Pattern::Scope,
                &["scope", "unrelated", "only change", "don't refactor"][..],
            ),
            (
                Pattern::Context,
                &[
                    "context",
                    "too much output",
                    "narrow the search",
                    "read only",
                    "token budget",
                ][..],
            ),
            (
                Pattern::Safety,
                &[
                    "ask before",
                    "approval",
                    "don't delete",
                    "do not delete",
                    "credential",
                ][..],
            ),
            (
                Pattern::Team,
                &["handoff", "documentation", "document this", "review notes"][..],
            ),
        ] {
            let negated_tests = pattern == Pattern::Tests
                && ["don't run tests", "do not run tests", "skip tests"]
                    .iter()
                    .any(|term| text.contains(term));
            let matched = terms.iter().any(|term| {
                if term.contains(' ') {
                    text.contains(term)
                } else {
                    text.split(|character: char| !character.is_alphanumeric())
                        .any(|word| word == *term)
                }
            });
            if matched && !negated_tests && !self.matches.contains(&pattern) {
                self.matches.push(pattern);
            }
        }
    }

    pub(crate) fn outcome(
        &mut self,
        operation: Operation,
        exact: Option<ExactTest>,
        signature: [u8; 32],
        failed: bool,
        output: &str,
    ) -> Option<ExactTest> {
        let mut nix_recovery = false;
        let mut recovered = None;
        let operation = match operation {
            Operation::TestRun(signature, environment) => {
                let previous = self.failed_tests.take();
                match (environment, failed) {
                    (TestEnvironment::Direct, true) => {
                        let (attempts, exact) = match previous {
                            Some((target, attempts, prior)) if target == signature => (
                                attempts.saturating_add(1),
                                exact.filter(|test| Some(*test) == prior),
                            ),
                            _ => (1, exact),
                        };
                        self.failed_tests = Some((signature, attempts, exact));
                    }
                    (TestEnvironment::Nix, false) => {
                        if let Some((target, attempts, exact)) = previous
                            && target == signature
                            && attempts >= 2
                        {
                            nix_recovery = true;
                            recovered = exact;
                            self.matches.push(Pattern::NixTestRecovery);
                        }
                    }
                    (TestEnvironment::Direct, false) | (TestEnvironment::Nix, true) => {}
                }
                Operation::Test
            }
            operation => {
                self.failed_tests = None;
                operation
            }
        };
        if failed {
            let attempts = self
                .failed
                .as_ref()
                .filter(|previous| {
                    previous.operation == operation && previous.signature == signature
                })
                .map_or(1, |previous| previous.attempts.saturating_add(1));
            let run = self
                .identical
                .filter(|(previous, _)| *previous == signature)
                .map_or(1, |(_, run)| run.saturating_add(1));
            if run == 3 {
                self.matches.push(Pattern::UnchangedRetries);
            }
            self.identical = Some((signature, run));
            self.failed = Some(FailedRun {
                operation,
                signature,
                attempts,
            });
            self.large_output = None;
            self.workflow = Workflow::Idle;
            return None;
        }
        self.identical = None;
        // Large means at least 16 KiB of actual returned text, not a token or
        // monetary estimate. Fingerprints remain transient and session-local.
        if matches!(operation, Operation::Read | Operation::Search)
            && output.trim_end_matches('\n').len() >= 16 * 1024
        {
            use sha2::{Digest, Sha256};
            let current = (
                operation,
                signature,
                Sha256::digest(output.as_bytes()).into(),
            );
            if self.large_output == Some(current) {
                self.matches.push(match operation {
                    Operation::Read => Pattern::RepeatedRead,
                    Operation::Search => Pattern::RepeatedSearch,
                    _ => unreachable!("read/search operation"),
                });
            }
            self.large_output = Some(current);
        } else {
            self.large_output = None;
        }
        if self
            .failed
            .as_ref()
            .is_some_and(|previous| previous.operation == operation)
            && let Some(previous) = self.failed.take()
            && previous.signature != signature
        {
            match operation {
                Operation::Test if !nix_recovery => self.matches.push(Pattern::TestRecovery),
                Operation::Build => self.matches.push(Pattern::BuildRecovery),
                Operation::Shell if previous.attempts >= 3 => {
                    self.matches.push(Pattern::RetryRecovery)
                }
                Operation::Test
                | Operation::TestRun(_, _)
                | Operation::Shell
                | Operation::Read
                | Operation::Search
                | Operation::Edit
                | Operation::Format
                | Operation::Generate
                | Operation::FormatTest
                | Operation::GenerateTest
                | Operation::Other => {}
            }
        }
        self.workflow = match (&self.workflow, operation) {
            (_, Operation::FormatTest) => {
                self.matches.push(Pattern::FormatTest);
                Workflow::Idle
            }
            (_, Operation::GenerateTest) => {
                self.matches.push(Pattern::GenerateTest);
                Workflow::Idle
            }
            (Workflow::Edited, Operation::Read | Operation::Search) => Workflow::Edited,
            (Workflow::Generated, Operation::Read | Operation::Search) => Workflow::Generated,
            (Workflow::Formatted, Operation::Read | Operation::Search) => Workflow::Formatted,
            (Workflow::Read, Operation::Search) => Workflow::Read,
            (_, Operation::Read) => Workflow::Read,
            (Workflow::Read | Workflow::Edited, Operation::Edit) => Workflow::Edited,
            (_, Operation::Generate) => Workflow::Generated,
            (_, Operation::Format) => Workflow::Formatted,
            (Workflow::Edited, Operation::Test) => {
                self.matches.push(Pattern::EditTest);
                Workflow::Idle
            }
            (Workflow::Generated, Operation::Test) => {
                self.matches.push(Pattern::GenerateTest);
                Workflow::Idle
            }
            (Workflow::Formatted, Operation::Test) => {
                self.matches.push(Pattern::FormatTest);
                Workflow::Idle
            }
            _ => Workflow::Idle,
        };
        recovered
    }

    /// How often the last call failed in a row.
    pub(crate) fn identical_failures(&self) -> u32 {
        self.identical.map_or(0, |(_, run)| run)
    }

    /// There was another call, or a result that is no failure for sure.
    pub(crate) fn end_run(&mut self) {
        self.identical = None;
        self.break_chain();
    }

    /// The state after a line that was too large to read.
    pub(crate) fn after_unreadable(&self) -> Self {
        Self {
            identical: self.identical,
            ..Self::default()
        }
    }

    /// What comes next doesn't follow from what was before. Only the run of
    /// identical failures goes on.
    pub(crate) fn break_chain(&mut self) {
        self.workflow = Workflow::Idle;
        self.failed = None;
        self.failed_tests = None;
        self.large_output = None;
    }
}
