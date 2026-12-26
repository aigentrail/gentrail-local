//! Pure test-command classification and replay counters.

use crate::analysis::{Operation, Recommendation, TestEnvironment};
use crate::report::Source;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEFAULT_MESSAGE: &str =
    "Use the project’s nix develop environment unless it’s already active.";

pub fn python3(input: Option<&Value>) -> bool {
    input
        .and_then(|v| v.get("command"))
        .and_then(Value::as_str)
        .and_then(|s| s.split_ascii_whitespace().next())
        == Some("python3")
}

pub fn direct(operation: Operation) -> bool {
    matches!(operation, Operation::TestRun(_, TestEnvironment::Direct))
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Tool {
    Claude,
    Pi,
    Codex,
    PiPython,
}
impl Tool {
    pub fn for_call(source: Option<Source>, name: &str) -> Option<Self> {
        let tool = match source? {
            Source::Claude => Self::Claude,
            Source::Pi => Self::Pi,
            Source::Codex => Self::Codex,
            _ => return None,
        };
        (tool.name() == name).then_some(tool)
    }
    pub fn for_item(item: &Recommendation) -> Option<Self> {
        match item.id.as_str() {
            "claude-recovery-nix-tests" => Some(Self::Claude),
            "pi-missing-command" => Some(Self::PiPython),
            "pi-recovery-nix-tests" => Some(Self::Pi),
            "codex-recovery-nix-tests" => Some(Self::Codex),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "Bash",
            Self::Pi | Self::PiPython => "bash",
            Self::Codex => "exec_command",
        }
    }
    /// The name in a hook event. Codex records `exec_command` in its history but
    /// calls every shell tool `Bash` in its hooks.
    pub fn hook_name(self) -> &'static str {
        match self {
            Self::Codex => "Bash",
            _ => self.name(),
        }
    }
    pub fn default_message(self) -> &'static str {
        match self {
            Self::PiPython => {
                "Check that python3 is available in the project environment before running it."
            }
            _ => DEFAULT_MESSAGE,
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Self::PiPython => "Direct python3 commands",
            _ => "Tests run without a nix develop wrapper",
        }
    }
    pub fn eligible(self, sample: Replay) -> bool {
        let relevant = match self {
            Self::PiPython => sample.missing,
            _ => sample.failed,
        };
        relevant >= 2 && relevant == sample.matches
    }
    pub fn field(self, trigger: Trigger) -> &'static str {
        match (self, trigger) {
            (Self::PiPython, _) => "direct_python3",
            (_, Trigger::Exact(test)) => test.field(),
            (_, Trigger::Direct) => "direct_test",
        }
    }
    pub fn expression(self, trigger: Trigger) -> String {
        // Claude Code calls its shell tool `Bash` too. Older versions of Gentrail
        // that share the rules file don't know `codex`, and must not fail on it.
        let agent = match self {
            Self::Codex => "has(e.codex) && e.codex == true && ",
            _ => "",
        };
        format!(
            "{agent}e.tool_name == '{}' && e.{} == true",
            self.hook_name(),
            self.field(trigger)
        )
    }
    /// The current form of a rule that an earlier version generated for Codex.
    /// The old form had the name from the history, so it never matched a call.
    pub fn upgrade(expression: &str) -> Option<String> {
        [Trigger::Direct]
            .into_iter()
            .chain(ExactTest::ALL.map(Trigger::Exact))
            .find(|&trigger| {
                let field = Self::Codex.field(trigger);
                expression == format!("e.tool_name == 'exec_command' && e.{field} == true")
            })
            .map(|trigger| Self::Codex.expression(trigger))
    }
    pub fn prefix(self) -> String {
        if self == Self::PiPython {
            return "gentrail:python3:v1:bash:".into();
        }
        format!("gentrail:nix-tests:v1:{}:", self.name())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Direct,
    Exact(ExactTest),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExactTest {
    CargoTest,
    GoTest,
    NpmTest,
    Pytest,
}

impl ExactTest {
    pub const ALL: [Self; 4] = [Self::CargoTest, Self::GoTest, Self::NpmTest, Self::Pytest];
    pub fn command(self) -> &'static str {
        match self {
            Self::CargoTest => "cargo test",
            Self::GoTest => "go test",
            Self::NpmTest => "npm test",
            Self::Pytest => "pytest",
        }
    }
    pub fn field(self) -> &'static str {
        match self {
            Self::CargoTest => "bare_cargo_test",
            Self::GoTest => "bare_go_test",
            Self::NpmTest => "bare_npm_test",
            Self::Pytest => "bare_pytest",
        }
    }
    pub fn detect(operation: Operation, input: Option<&Value>) -> Option<Self> {
        if !direct(operation) {
            return None;
        }
        let input = input?;
        let command = input
            .get("command")
            .or_else(|| input.get("cmd"))?
            .as_str()?
            .trim();
        Self::ALL.into_iter().find(|test| test.command() == command)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCounts {
    pub recoveries: u64,
    pub matches: u64,
    pub passed: u64,
    pub failed: u64,
}

type ExactCounts = [TestCounts; ExactTest::ALL.len()];
fn no_exact_tests(counts: &ExactCounts) -> bool {
    counts.iter().all(|c| *c == TestCounts::default())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replay {
    #[serde(default, skip_serializing_if = "no_exact_tests")]
    pub exact: ExactCounts,
    pub calls: u64,
    pub matches: u64,
    pub passed: u64,
    pub failed: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub missing: u64,
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
impl Replay {
    pub fn for_trigger(self, trigger: Trigger) -> Self {
        match trigger {
            Trigger::Direct => self,
            Trigger::Exact(test) => {
                let counts = self.exact[test as usize];
                Self {
                    calls: self.calls,
                    matches: counts.matches,
                    passed: counts.passed,
                    failed: counts.failed,
                    ..Self::default()
                }
            }
        }
    }
    pub fn merge(&mut self, other: Self) {
        for (total, row) in self.exact.iter_mut().zip(other.exact) {
            total.recoveries += row.recoveries;
            total.matches += row.matches;
            total.passed += row.passed;
            total.failed += row.failed;
        }
        self.calls += other.calls;
        self.matches += other.matches;
        self.passed += other.passed;
        self.failed += other.failed;
        self.missing += other.missing;
        debug_assert!(self.missing <= self.failed);
    }
    // The predicate has two inputs. Replay each distinct input once with its multiplicity.
    pub fn evaluate(self, tool: Tool, trigger: Trigger) -> Result<String, String> {
        let matcher = crate::cel::Matcher::from_expression(&tool.expression(trigger))?;
        let mut matched = 0;
        for (direct, count) in [
            (
                false,
                self.calls
                    .checked_sub(self.matches)
                    .ok_or("Invalid call counts")?,
            ),
            (true, self.matches),
        ] {
            if matcher.matches(&json!({"codex": tool == Tool::Codex,
                "tool_name": tool.hook_name(), (tool.field(trigger)): direct}))?
            {
                matched += count;
            }
        }
        let unknown = matched
            .checked_sub(self.passed)
            .and_then(|n| n.checked_sub(self.failed))
            .ok_or("Invalid replay outcomes")?;
        if matched != self.matches {
            return Err("Replay disagrees with the rule template".into());
        }
        if self.calls == 0 {
            return Ok("No supported calls in this scan. Rescan before installing.".into());
        }
        Ok(format!(
            "{} {} calls · {matched} matches\n{} failed · {} succeeded · {unknown} unknown results",
            self.calls,
            tool.name(),
            self.failed,
            self.passed
        ))
    }
}
