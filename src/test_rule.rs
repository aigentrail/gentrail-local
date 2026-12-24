//! Bounded policy templates. Neither transcripts nor pi can supply CEL or an action.
use crate::analysis::{Operation, Recommendation, TestEnvironment};
use crate::report::Source;
use crate::scope::{Mode, Scope};
use crate::{hook, hooks};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub(crate) fn python3(input: Option<&Value>) -> bool {
    input
        .and_then(|v| v.get("command"))
        .and_then(Value::as_str)
        .and_then(|s| s.split_ascii_whitespace().next())
        == Some("python3")
}

pub(crate) fn direct(operation: Operation) -> bool {
    matches!(operation, Operation::TestRun(_, TestEnvironment::Direct))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tool {
    Claude,
    Pi,
    Codex,
    PiPython,
}
impl Tool {
    pub(crate) fn for_call(source: Option<Source>, name: &str) -> Option<Self> {
        let tool = match source? {
            Source::Claude => Self::Claude,
            Source::Pi => Self::Pi,
            Source::Codex => Self::Codex,
            _ => return None,
        };
        (tool.name() == name).then_some(tool)
    }
    pub(crate) fn for_item(item: &Recommendation) -> Option<Self> {
        match item.id.as_str() {
            "claude-recovery-nix-tests" => Some(Self::Claude),
            "pi-missing-command" => Some(Self::PiPython),
            "pi-recovery-nix-tests" => Some(Self::Pi),
            "codex-recovery-nix-tests" => Some(Self::Codex),
            _ => None,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Claude => "Bash",
            Self::Pi | Self::PiPython => "bash",
            Self::Codex => "exec_command",
        }
    }
    pub fn agent(self) -> hooks::Agent {
        match self {
            Self::Claude => hooks::Agent::Claude,
            Self::Pi | Self::PiPython => hooks::Agent::Pi,
            Self::Codex => hooks::Agent::Codex,
        }
    }
    fn default_message(self) -> &'static str {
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
    fn field(self, trigger: Trigger) -> &'static str {
        match (self, trigger) {
            (Self::PiPython, _) => "direct_python3",
            (_, Trigger::Exact(test)) => test.field(),
            (_, Trigger::Direct) => "direct_test",
        }
    }
    pub(crate) fn expression(self, trigger: Trigger) -> String {
        format!(
            "e.tool_name == '{}' && e.{} == true",
            self.name(),
            self.field(trigger)
        )
    }
    fn prefix(self) -> String {
        if self == Self::PiPython {
            return "gentrail:python3:v1:bash:".into();
        }
        format!("gentrail:nix-tests:v1:{}:", self.name())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    Direct,
    Exact(ExactTest),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExactTest {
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
pub(crate) struct TestCounts {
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
pub(crate) struct Replay {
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
            if matcher.matches(&json!({"tool_name":tool.name(),(tool.field(trigger)):direct}))? {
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

pub(crate) struct Tag {
    pub tool: Tool,
    pub revision: u64,
}
impl Tag {
    pub fn parse(name: &str) -> Option<Self> {
        if let Some(suffix) = name.strip_prefix("gentrail:python3:v1:bash:") {
            return Some(Self {
                tool: Tool::PiPython,
                revision: suffix.split(':').next()?.parse().ok()?,
            });
        }
        let mut parts = name.strip_prefix("gentrail:nix-tests:v1:")?.split(':');
        let tool = match parts.next()? {
            "Bash" => Tool::Claude,
            "bash" => Tool::Pi,
            "exec_command" => Tool::Codex,
            _ => return None,
        };
        Some(Self {
            tool,
            revision: parts.next()?.parse().ok()?,
        })
    }
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Decision {
    pub revision: u64,
    pub matched: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub warned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<Attempt>,
}

// Compare only consecutive shell calls in one session. Never join on tool name
// alone: a different test, another session or a later retry is not a correction.
#[derive(Serialize, Deserialize)]
pub(crate) struct Attempt {
    session: u64,
    target: Option<u64>,
    time: i64,
    wrapped: bool,
}
impl Tag {
    pub fn attempt(
        &self,
        session: Option<&str>,
        operation: Operation,
        input: &Value,
    ) -> Option<Attempt> {
        let session = session.filter(|id| !id.is_empty() && id.len() <= 512)?;
        let key = |bytes: &[u8]| {
            let hash = Sha256::new()
                .chain_update(self.revision.to_le_bytes())
                .chain_update(session.as_bytes())
                .chain_update([0])
                .chain_update(bytes)
                .finalize();
            let mut key = [0; 8];
            key.copy_from_slice(&hash[..8]);
            u64::from_le_bytes(key)
        };
        let (target, wrapped) = if self.tool == Tool::PiPython {
            let cmd = input.get("command")?.as_str()?.trim();
            let python = cmd
                .strip_prefix("nix develop -c ")
                .or_else(|| cmd.strip_prefix("nix develop --command "));
            let command = python.unwrap_or(cmd).trim_start();
            (
                (command.split_ascii_whitespace().next() == Some("python3"))
                    .then(|| key(command.as_bytes())),
                python.is_some(),
            )
        } else if let Operation::TestRun(signature, environment) = operation {
            (Some(key(&signature)), environment == TestEnvironment::Nix)
        } else {
            (None, false)
        };
        Some(Attempt {
            session: key(&[]),
            target,
            time: chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).timestamp(),
            wrapped,
        })
    }
}
#[derive(Default)]
struct FollowUps {
    pending: std::collections::HashMap<u64, Attempt>,
    warned: u32,
    wrapped: u32,
    repeated: u32,
}
impl FollowUps {
    fn observe(&mut self, d: Decision) {
        self.warned += u32::from(d.warned);
        let Some(next) = d.attempt else { return };
        if let Some(last) = self.pending.remove(&next.session)
            && (0..=600).contains(&next.time.saturating_sub(last.time))
            && last.target.is_some()
            && last.target == next.target
        {
            self.wrapped += u32::from(next.wrapped);
            self.repeated += u32::from(d.matched && !next.wrapped);
        }
        if d.warned {
            self.pending.insert(next.session, next);
        }
        debug_assert!(self.wrapped + self.repeated <= self.warned);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Observe,
    Warn,
    Block,
    Disabled,
    Remove,
}
impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Observe => "Observe",
            Self::Warn => "Warn",
            Self::Block => "Block",
            Self::Disabled => "Disabled",
            Self::Remove => "Remove",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Observe => Self::Warn,
            Self::Warn => Self::Block,
            Self::Block | Self::Disabled | Self::Remove => Self::Observe,
        }
    }
    fn action(self) -> &'static str {
        match self {
            Self::Warn => "WARN",
            Self::Block => "BLOCK",
            _ => "LOG",
        }
    }
}
const DEFAULT_MESSAGE: &str =
    "Use the project’s nix develop environment unless it’s already active.";
const EDITED: &str = "The generated rule was edited or duplicated. Review rules.json manually.";

fn entry(tool: Tool, trigger: Trigger, stage: Stage, message: &str, revision: u64) -> Value {
    let mut rule = json!({
        "action": stage.action(),
        "enabled": stage != Stage::Disabled,
        "message": message,
        "condition": {"cel": tool.expression(trigger)}
    });
    let digest = Sha256::digest(rule.to_string().as_bytes());
    rule["name"] = json!(format!("{}{revision}:{digest:x}", tool.prefix()));
    rule
}

pub(crate) struct Policy {
    pub trigger: Trigger,
    pub path: PathBuf,
    pub tool: Tool,
    pub current: Option<Stage>,
    pub message: String,
    revision: Option<u64>,
    before: Option<Vec<u8>>,
    document: Value,
    index: Option<usize>,
}
impl Policy {
    pub fn has_other_active_rules(&self) -> bool {
        self.document["rules"].as_array().is_some_and(|rules| {
            rules.iter().enumerate().any(|(index, rule)| {
                Some(index) != self.index
                    && rule["enabled"] != false
                    && matches!(rule["action"].as_str(), Some("WARN" | "BLOCK"))
            })
        })
    }

    pub fn description(&self) -> String {
        match self.trigger {
            Trigger::Direct => self.tool.description().into(),
            Trigger::Exact(test) => format!(
                "Only {} without arguments or a nix develop wrapper",
                test.command()
            ),
        }
    }
    #[cfg(unix)]
    pub fn load(home: &Path, scope: &Scope, tool: Tool) -> Result<Self, String> {
        let path = match scope {
            Scope::User => home.join(".config/gentrail/rules.json"),
            Scope::Repo(root) | Scope::Dir(root) => root.join(".gentrail/rules.json"),
        };
        let before = crate::hook_files::Target::open(&path, false, false)?
            .map(|file| file.read())
            .transpose()?
            .flatten();
        let document: Value = if let Some(bytes) = &before {
            hook::validate(bytes)?;
            serde_json::from_slice(bytes).map_err(|_| "Invalid rules.json")?
        } else {
            json!({"rules":[]})
        };
        let mut current = None;
        let mut trigger = Trigger::Direct;
        let mut message = tool.default_message().to_string();
        let mut revision = None;
        let mut index = None;
        let prefix = tool.prefix();
        for (i, rule) in document["rules"]
            .as_array()
            .ok_or("Missing rules list")?
            .iter()
            .enumerate()
        {
            let Some(name) = rule["name"]
                .as_str()
                .filter(|name| name.starts_with(&prefix))
            else {
                continue;
            };
            let tag = Tag::parse(name).ok_or(EDITED)?;
            if tool != Tool::PiPython
                && let Some(test) = ExactTest::ALL
                    .into_iter()
                    .find(|&test| rule["condition"]["cel"] == tool.expression(Trigger::Exact(test)))
            {
                trigger = Trigger::Exact(test);
            }
            message = rule["message"].as_str().ok_or(EDITED)?.to_owned();
            let stage = [Stage::Observe, Stage::Warn, Stage::Block, Stage::Disabled]
                .into_iter()
                .find(|&stage| entry(tool, trigger, stage, &message, tag.revision) == *rule)
                .ok_or(EDITED)?;
            if current.replace(stage).is_some() {
                return Err(EDITED.into());
            }
            index = Some(i);
            revision = Some(tag.revision);
        }
        Ok(Self {
            path,
            trigger,
            tool,
            current,
            message,
            revision,
            before,
            document,
            index,
        })
    }
    #[cfg(not(unix))]
    pub fn load(_: &Path, _: &Scope, _: Tool) -> Result<Self, String> {
        Err("Local rules require Unix".into())
    }

    pub fn hook_status(&self, home: Option<&Path>, scope: &Scope) -> &'static str {
        let status = hooks::run(
            hooks::Action::Status,
            hooks::Selection::One(self.tool.agent()),
            scope,
            Mode::Observe,
            home,
        );
        match status.as_ref().ok().and_then(|rows| rows.first()) {
            Some(row) if row.state == hooks::State::Configured => match row.mode {
                Some(Mode::Enforce) => "Enforcement configured. Restart after changing the hook.",
                _ => "The hook records matches silently.",
            },
            Some(row) if row.state == hooks::State::Absent => {
                "No hook installed. Install it in Agent hooks or review activation below."
            }
            _ => "Cannot verify the hook. Check Agent hooks before relying on this rule.",
        }
    }

    #[cfg(unix)]
    pub fn audit(&self) -> Result<String, String> {
        use cap_fs_ext::OpenOptionsFollowExt;
        use cap_std::fs::OpenOptionsExt;
        use std::io::{BufRead, BufReader, Read};
        if self.current == Some(Stage::Disabled) {
            return Ok("Disabled. This rule no longer evaluates tool calls.".into());
        }
        let revision = self.revision.ok_or("No installed revision")?;
        let Some(parent) = self.path.parent() else {
            return Err("Invalid rule path".into());
        };
        let directory =
            crate::scan::open_home(parent).map_err(|_| "Cannot access audit directory")?;
        let file = match directory.open_with(
            "hook-events.jsonl",
            cap_std::fs::OpenOptions::new()
                .read(true)
                .follow(cap_fs_ext::FollowSymlinks::No)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY),
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok("No hook events recorded yet.".into());
            }
            _ => return Err("Cannot open hook audit".into()),
        };
        let metadata = file.metadata().map_err(|_| "Cannot inspect audit")?;
        if !metadata.is_file() || metadata.len() >= 8 << 20 {
            return Err("Hook audit full or unavailable".into());
        }
        let mut calls = 0;
        let mut matches = 0;
        let mut enforcing = 0;
        let mut follow = FollowUps::default();
        #[derive(Deserialize)]
        struct Row {
            nix_test: Option<Decision>,
            python3: Option<Decision>,
            mode: String,
        }
        for line in BufReader::new(file.take(8 << 20)).lines() {
            let row: Row = serde_json::from_str(&line.map_err(|_| "Cannot read audit")?)
                .map_err(|_| "Incomplete hook audit")?;
            if let Some(d) = (if self.tool == Tool::PiPython {
                row.python3
            } else {
                row.nix_test
            }) && d.revision == revision
            {
                calls += 1;
                matches += u32::from(d.matched);
                enforcing += u32::from(row.mode == "enforce");
                if row.mode == "enforce" {
                    follow.observe(d);
                }
            }
        }
        if calls == 0 {
            return Ok("No hook calls recorded for this revision yet.".into());
        }
        if follow.warned > 0 {
            return Ok(format!(
                "{} warned · {} retried via Nix · {} repeated · {} unclear",
                follow.warned,
                follow.wrapped,
                follow.repeated,
                follow.warned - follow.wrapped - follow.repeated
            ));
        }
        Ok(format!(
            "{matches} matches in {calls} calls · {enforcing} in enforce mode"
        ))
    }
    #[cfg(not(unix))]
    pub fn audit(&self) -> Result<String, String> {
        Err("Hook audit unavailable".into())
    }

    #[cfg(unix)]
    pub fn commit(
        mut self,
        stage: Stage,
        track: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if !self.allowed(stage) {
            return Err("Invalid rule transition".into());
        }
        let rules = self.document["rules"]
            .as_array_mut()
            .ok_or("Invalid rules list")?;
        if stage == Stage::Remove {
            rules.remove(self.index.ok_or(EDITED)?);
        } else {
            let revision = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| "Invalid clock")?
                    .as_nanos(),
            )
            .map_err(|_| "Invalid clock")?;
            let new = entry(self.tool, self.trigger, stage, &self.message, revision);
            if let Some(index) = self.index {
                rules[index] = new;
            } else {
                rules.push(new);
            }
        }
        let bytes =
            serde_json::to_vec_pretty(&self.document).map_err(|_| "Cannot encode policy")?;
        hook::validate(&bytes)?;
        let file = crate::hook_files::Target::open(&self.path, true, true)?
            .ok_or("Cannot open rule file")?;
        let after = Some(bytes);
        file.replace(&self.before, &after)?;
        if let Err(error) = track() {
            file.replace(&after, &self.before)
                .map_err(|_| "Tracking failed. Inspect rules.json before continuing.")?;
            return Err(error);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    pub fn commit(self, _: Stage, _: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        Err("Local rules require Unix".into())
    }
    pub fn allowed(&self, stage: Stage) -> bool {
        match self.current {
            None => matches!(stage, Stage::Warn | Stage::Block | Stage::Observe),
            Some(old) => {
                stage == old
                    || stage == old.next()
                    || matches!(stage, Stage::Disabled | Stage::Remove | Stage::Observe)
            }
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod properties {
    use super::*;
    use crate::hook::Outcome;
    use hegel::{TestCase, generators as gs};
    use std::fs;

    // Regression: Enforcing a rule turned a connected hook into a local one.
    #[test]
    fn enforcing_a_rule_keeps_the_hook_connected_or_local() {
        for connected in [true, false] {
            for tool in [Tool::Pi, Tool::Claude, Tool::Codex] {
                let root = crate::test_home().unwrap();
                let home = root.path();
                let (agent, scope) = (tool.agent(), Scope::User);
                if connected {
                    hooks::install_saas(agent, &scope, Mode::Observe, Some(home)).unwrap();
                } else {
                    hooks::Activation::Install(Mode::Observe)
                        .apply(agent, &scope, Some(home), || Ok(()))
                        .unwrap();
                }
                let promote =
                    hooks::Activation::plan(agent, &scope, Some(home), Mode::Enforce).unwrap();
                assert!(promote == hooks::Activation::Promote);
                Policy::load(home, &scope, tool)
                    .unwrap()
                    .commit(Stage::Block, || {
                        promote.apply(agent, &scope, Some(home), || Ok(()))
                    })
                    .unwrap();
                let status = hooks::status(agent, &scope, Some(home)).unwrap();
                assert!(status.state == hooks::State::Configured);
                assert!(status.mode == Some(Mode::Enforce));
                assert_eq!(status.saas, connected, "{}", agent.name());
            }
        }
    }

    #[hegel::test]
    fn generated_policy_and_replay_agree_across_transitions(tc: TestCase) {
        let root = crate::test_home().unwrap();
        let home = root.path();
        crate::history::History::open(home).unwrap();
        let scope = if tc.draw(gs::booleans()) {
            Scope::User
        } else {
            Scope::Dir(home.to_owned())
        };
        let tool = [Tool::Pi, Tool::Claude, Tool::Codex, Tool::PiPython]
            [tc.draw(gs::integers::<u8>().max_value(3)) as usize];
        let python = tool == Tool::PiPython;
        let passed = u64::from(tc.draw(gs::integers::<u8>()));
        let failed = u64::from(tc.draw(gs::integers::<u8>()));
        let unknown = u64::from(tc.draw(gs::integers::<u8>()));
        let missing = u64::from(tc.draw(gs::integers::<u8>())).min(failed);
        let sample = Replay {
            exact: Default::default(),
            calls: passed + failed + unknown,
            matches: passed + failed + unknown,
            passed,
            failed,
            missing,
        };
        sample.evaluate(tool, Trigger::Direct).unwrap();
        assert_eq!(
            tool.eligible(sample),
            failed >= 2 && passed == 0 && unknown == 0 && (!python || missing == failed)
        );
        let failures_only = Replay {
            calls: failed,
            matches: failed,
            failed,
            missing: if python { failed } else { 0 },
            ..Replay::default()
        };
        assert_eq!(tool.eligible(failures_only), failed >= 2);
        assert!(!tool.eligible(Replay {
            calls: failed + 1,
            matches: failed + 1,
            passed: 1,
            ..failures_only
        }));
        let activation =
            |mode| hooks::Activation::plan(tool.agent(), &scope, Some(home), mode).unwrap();
        let load = || Policy::load(home, &scope, tool).unwrap();
        let path = load().path;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original =
            json!({"rules":[{"condition":{"cel":"false"},"action":"BLOCK","name":"unrelated"}]});
        fs::write(&path, original.to_string()).unwrap();
        let stale = load();
        assert!(load().commit(Stage::Disabled, || Ok(())).is_err());
        let install = activation(Mode::Observe);
        assert!(
            load()
                .commit(Stage::Observe, || install.apply(
                    tool.agent(),
                    &scope,
                    Some(home),
                    || Err("tracking failed".into())
                ))
                .is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original.to_string());
        assert!(activation(Mode::Observe) == hooks::Activation::Install(Mode::Observe));
        let seed = tc.draw(gs::integers::<u16>());
        let exact = ExactTest::ALL[tc.draw(gs::integers::<u8>().max_value(3)) as usize];
        let bare = !python && tc.draw(gs::booleans());
        let narrow = !python && tc.draw(gs::booleans());
        let test = if python {
            format!("python3 crate-{seed}.py")
        } else if bare {
            exact.command().to_owned()
        } else {
            format!("cargo test --package 'crate-{seed}'")
        };
        let command = match seed % 5 {
            0 => format!("nix develop .#dev -c {test}"),
            1 => format!("echo '{test}'"),
            2 if python => format!("python3x {test}"),
            2 => format!("{test} --no-run"),
            3 if python => format!(" {test}"),
            3 => format!("bash -c \"{test}\""),
            _ => test.clone(),
        };
        let input = json!({"command":command});
        let name = tool.name();
        let event =
            json!({"hook_event_name":"PreToolUse","session_id":"private-session","tool_name":name,"tool_input":input}).to_string();
        let matched = seed % 5 >= 3;
        let root = home.join(".pi/agent/sessions");
        fs::create_dir_all(&root).unwrap();
        let failed = tc.draw(gs::booleans());
        let call = json!({"timestamp":"2026-01-12T00:00:00Z","type":"message","message":{"role":"assistant","content":[{"type":"toolCall","id":"1","name":"bash","arguments":input}]}});
        let result = json!({"timestamp":"2026-01-12T00:00:01Z","type":"message","message":{"role":"toolResult","toolCallId":"1","isError":failed,"content":[{"type":"text","text":"bash: python3: command not found"}]}});
        fs::write(root.join("session.jsonl"), format!("{call}\n{result}\n")).unwrap();
        let end = "2026-02-01T00:00:00Z".parse().unwrap();
        for _ in 0..2 {
            let analysis = crate::analysis::scan(home, end, &Scope::User).unwrap();
            let template = if python { Tool::PiPython } else { Tool::Pi };
            let replay = analysis.diagnostics.replay[template as usize];
            assert_eq!(
                replay,
                Replay {
                    calls: 1,
                    exact: std::array::from_fn(|i| {
                        let hit = i == exact as usize && bare && seed % 5 == 4;
                        TestCounts {
                            recoveries: 0,
                            matches: hit.into(),
                            failed: (hit && failed).into(),
                            passed: (hit && !failed).into(),
                        }
                    }),
                    matches: u64::from(matched),
                    failed: u64::from(matched && failed),
                    passed: u64::from(matched && !failed),
                    missing: u64::from(python && matched && failed)
                }
            );
            assert_eq!(analysis.diagnostics.replay_days.len(), usize::from(matched));
            replay.evaluate(template, Trigger::Direct).unwrap();
            if narrow {
                replay
                    .for_trigger(Trigger::Exact(exact))
                    .evaluate(template, Trigger::Exact(exact))
                    .unwrap();
            }
        }
        let matched = if narrow {
            bare && seed % 5 == 4
        } else {
            matched
        };
        let run = |mode| hook::run(&scope, Some(home), mode, &mut event.as_bytes());
        for stage in [
            Stage::Observe,
            Stage::Warn,
            Stage::Block,
            Stage::Disabled,
            Stage::Remove,
        ] {
            let mode = if stage == Stage::Observe {
                Mode::Observe
            } else {
                Mode::Enforce
            };
            let plan = activation(mode);
            let mut pending = load();
            if stage == Stage::Observe && narrow {
                pending.trigger = Trigger::Exact(exact);
            }
            pending
                .commit(stage, || {
                    plan.apply(tool.agent(), &scope, Some(home), || Ok(()))
                })
                .unwrap();
            assert!(activation(mode) == hooks::Activation::Keep);
            assert!(
                install
                    .apply(tool.agent(), &scope, Some(home), || Ok(()))
                    .is_err()
            );
            let policy = load();
            assert_eq!(policy.current, (stage != Stage::Remove).then_some(stage));
            assert!(matches!(run(Mode::Observe), Outcome::Allow));
            match (stage, matched, run(Mode::Enforce)) {
                (Stage::Warn, true, Outcome::Warn(_)) | (Stage::Block, true, Outcome::Block(_)) => {
                }
                (Stage::Observe | Stage::Disabled | Stage::Remove, _, Outcome::Allow)
                | (_, false, Outcome::Allow) => {}
                _ => panic!("hook disagreed with the generated command class"),
            }
            if stage == Stage::Warn && matched {
                let same_session = tc.draw(gs::booleans());
                let same_target = tc.draw(gs::booleans());
                let target = if same_target {
                    test.clone()
                } else {
                    format!("{test} other")
                };
                let session = if same_session {
                    "private-session"
                } else {
                    "other"
                };
                let retry=json!({"hook_event_name":"PreToolUse","session_id":session,"tool_name":name,"tool_input":{"command":format!("nix develop -c {target}")}}).to_string();
                assert!(matches!(
                    hook::run(&scope, Some(home), Mode::Enforce, &mut retry.as_bytes()),
                    Outcome::Allow
                ));
                let n = u32::from(same_session && same_target);
                assert_eq!(
                    policy.audit().unwrap(),
                    format!(
                        "1 warned · {n} retried via Nix · 0 repeated · {} unclear",
                        1 - n
                    )
                );
            }
            if stage == Stage::Observe {
                let audit = fs::read_to_string(path.with_file_name("hook-events.jsonl")).unwrap();
                let last: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
                assert_eq!(
                    last[if python { "python3" } else { "nix_test" }]["matched"],
                    matched
                );
                assert!(!audit.contains("crate-"));
            }
        }
        let log = fs::read_to_string(path.with_file_name("hook-events.jsonl")).unwrap();
        assert!(!log.contains("private-session") && !log.contains("crate-"));
        let after: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(after, original);
        assert!(stale.commit(Stage::Observe, || Ok(())).is_err());
    }
}
