//! Bounded policy templates. Neither transcripts nor pi can supply CEL or an action.
use crate::{hook, hooks};
use gentrail_core::analysis::{Operation, TestEnvironment};
use gentrail_core::scope::{Mode, Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub use gentrail_core::test_signal::{
    ExactTest, Replay, TestCounts, Tool, Trigger, direct, python3,
};

pub fn tool_agent(tool: Tool) -> hooks::Agent {
    match tool {
        Tool::Claude => hooks::Agent::Claude,
        Tool::Pi | Tool::PiPython => hooks::Agent::Pi,
        Tool::Codex => hooks::Agent::Codex,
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
pub enum Stage {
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
const EDITED: &str = "The generated rule was edited or duplicated. Review rules.json manually.";

fn entry(tool: Tool, expression: &str, stage: Stage, message: &str, revision: u64) -> Value {
    let mut rule = json!({
        "action": stage.action(),
        "enabled": stage != Stage::Disabled,
        "message": message,
        "condition": {"cel": expression}
    });
    let digest = Sha256::digest(rule.to_string().as_bytes());
    rule["name"] = json!(format!("{}{revision}:{digest:x}", tool.prefix()));
    rule
}

pub struct Policy {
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
    pub fn load(home: &Path, scope: &Scope, tool: Tool) -> Result<Self, String> {
        let path = match scope {
            Scope::User => home.join(".config/gentrail/rules.json"),
            Scope::Repo(root) | Scope::Dir(root) => root.join(".gentrail/rules.json"),
        };
        let before = gentrail_core::hook_files::Target::open(&path, false, false)?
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
            let saved = rule["condition"]["cel"].as_str().ok_or(EDITED)?;
            let upgraded = Tool::upgrade(saved);
            let expression = upgraded.as_deref().unwrap_or(saved);
            if tool != Tool::PiPython
                && let Some(test) = ExactTest::ALL
                    .into_iter()
                    .find(|&test| expression == tool.expression(Trigger::Exact(test)))
            {
                trigger = Trigger::Exact(test);
            }
            if expression != tool.expression(trigger) {
                return Err(EDITED.into());
            }
            message = rule["message"].as_str().ok_or(EDITED)?.to_owned();
            let stage = [Stage::Observe, Stage::Warn, Stage::Block, Stage::Disabled]
                .into_iter()
                .find(|&stage| entry(tool, saved, stage, &message, tag.revision) == *rule)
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

    pub fn hook_status(&self, home: Option<&Path>, scope: &Scope) -> &'static str {
        let status = hooks::run(
            hooks::Action::Status,
            hooks::Selection::One(tool_agent(self.tool)),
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

    pub fn audit(&self) -> Result<String, String> {
        use std::io::{BufRead, BufReader, Read};
        if self.current == Some(Stage::Disabled) {
            return Ok("Disabled. This rule no longer evaluates tool calls.".into());
        }
        let revision = self.revision.ok_or("No installed revision")?;
        let Some(parent) = self.path.parent() else {
            return Err("Invalid rule path".into());
        };
        let directory =
            gentrail_core::scan::open_home(parent).map_err(|_| "Cannot access audit directory")?;
        let mut files = Vec::new();
        for name in [hook::AUDIT_OLD, hook::AUDIT] {
            let options = &mut gentrail_core::hook_files::private_options();
            let file = match directory.open_with(name, options.read(true)) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                _ => return Err("Cannot open hook audit".into()),
            };
            let metadata = file.metadata().map_err(|_| "Cannot inspect audit")?;
            if !metadata.is_file() || metadata.len() > hook::AUDIT_MAX {
                return Err("Hook audit unavailable".into());
            }
            files.push(BufReader::new(file.take(hook::AUDIT_MAX)));
        }
        if files.is_empty() {
            return Ok("No hook events recorded yet.".into());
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
        for line in files.into_iter().flat_map(BufRead::lines) {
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
            let expression = self.tool.expression(self.trigger);
            let new = entry(self.tool, &expression, stage, &self.message, revision);
            if let Some(index) = self.index {
                rules[index] = new;
            } else {
                rules.push(new);
            }
        }
        let bytes =
            serde_json::to_vec_pretty(&self.document).map_err(|_| "Cannot encode policy")?;
        hook::validate(&bytes)?;
        let file = gentrail_core::hook_files::Target::open(&self.path, true, true)?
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
                let root = gentrail_core::test_home().unwrap();
                let home = root.path();
                let (agent, scope) = (tool_agent(tool), Scope::User);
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

    // Regression: a rule that an earlier version installed for Codex must not
    // look edited, and changing its stage must save the form that matches.
    #[test]
    fn an_installed_codex_rule_is_recognized_and_updated() {
        for trigger in [Trigger::Direct]
            .into_iter()
            .chain(ExactTest::ALL.map(Trigger::Exact))
        {
            let root = gentrail_core::test_home().unwrap();
            let home = root.path();
            let load = || Policy::load(home, &Scope::User, Tool::Codex);
            let path = load().unwrap().path;
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let field = Tool::Codex.field(trigger);
            let old = format!("e.tool_name == 'exec_command' && e.{field} == true");
            let write = |cel: &str| {
                let rule = entry(
                    Tool::Codex,
                    cel,
                    Stage::Warn,
                    Tool::Codex.default_message(),
                    7,
                );
                fs::write(&path, json!({"rules": [rule]}).to_string()).unwrap();
            };
            write(&old);
            let policy = load().unwrap();
            assert!(policy.trigger == trigger && policy.current == Some(Stage::Warn));
            policy.commit(Stage::Block, || Ok(())).unwrap();
            let saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(
                saved["rules"][0]["condition"]["cel"],
                Tool::Codex.expression(trigger)
            );
            assert!(load().unwrap().current == Some(Stage::Block));
            write(&format!("{old} && true"));
            assert!(load().is_err());
        }
    }

    // A Codex call matches the rules for Claude Code and for Codex, because both
    // call the tool `Bash`. Each rule still acts, in either order.
    #[test]
    fn a_codex_call_obeys_the_rules_for_both_agents() {
        let root = gentrail_core::test_home().unwrap();
        let home = root.path();
        let path = Policy::load(home, &Scope::User, Tool::Codex).unwrap().path;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let event = json!({"hook_event_name":"PreToolUse","session_id":"s","turn_id":"t",
            "tool_name":"Bash","tool_input":{"command":"cargo test"}})
        .to_string();
        let rule = |tool: Tool, stage, revision| {
            entry(
                tool,
                &tool.expression(Trigger::Direct),
                stage,
                Tool::Codex.default_message(),
                revision,
            )
        };
        for (claude, codex) in [(Stage::Block, Stage::Warn), (Stage::Warn, Stage::Block)] {
            let mut rules = [rule(Tool::Claude, claude, 1), rule(Tool::Codex, codex, 2)];
            for _ in 0..2 {
                fs::write(&path, json!({"rules": rules}).to_string()).unwrap();
                let outcome = hook::run(
                    &Scope::User,
                    Some(home),
                    Mode::Enforce,
                    &mut event.as_bytes(),
                );
                assert!(matches!(outcome, Outcome::Block(_)));
                let audit = fs::read_to_string(path.with_file_name("hook-events.jsonl")).unwrap();
                let last: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
                assert_eq!(last["nix_test"]["revision"], 2, "{last}");
                rules.reverse();
            }
        }
    }

    #[hegel::test]
    fn generated_policy_and_replay_agree_across_transitions(tc: TestCase) {
        let root = gentrail_core::test_home().unwrap();
        let home = root.path();
        gentrail_core::history::History::open(home).unwrap();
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
            |mode| hooks::Activation::plan(tool_agent(tool), &scope, Some(home), mode).unwrap();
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
                    tool_agent(tool),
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
        let name = tool.hook_name();
        let hook_event = |session: &str, input: Value| {
            let mut event = json!({"hook_event_name":"PreToolUse","session_id":session,"tool_name":name,"tool_input":input});
            if tool == Tool::Codex {
                event["turn_id"] = json!("turn");
            }
            event.to_string()
        };
        let event = hook_event("private-session", input.clone());
        let matched = seed % 5 >= 3;
        let root = home.join(".pi/agent/sessions");
        fs::create_dir_all(&root).unwrap();
        let failed = tc.draw(gs::booleans());
        let call = json!({"timestamp":"2026-01-12T00:00:00Z","type":"message","message":{"role":"assistant","content":[{"type":"toolCall","id":"1","name":"bash","arguments":input}]}});
        let result = json!({"timestamp":"2026-01-12T00:00:01Z","type":"message","message":{"role":"toolResult","toolCallId":"1","isError":failed,"content":[{"type":"text","text":"bash: python3: command not found"}]}});
        fs::write(root.join("session.jsonl"), format!("{call}\n{result}\n")).unwrap();
        let end = "2026-02-01T00:00:00Z".parse().unwrap();
        for _ in 0..2 {
            let analysis = gentrail_core::analysis::scan(home, end, &Scope::User).unwrap();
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
                    plan.apply(tool_agent(tool), &scope, Some(home), || Ok(()))
                })
                .unwrap();
            assert!(activation(mode) == hooks::Activation::Keep);
            assert!(
                install
                    .apply(tool_agent(tool), &scope, Some(home), || Ok(()))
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
                let retry = hook_event(
                    session,
                    json!({"command": format!("nix develop -c {target}")}),
                );
                assert!(matches!(
                    hook::run(&scope, Some(home), Mode::Enforce, &mut retry.as_bytes()),
                    Outcome::Allow
                ));
                let n = u32::from(same_session && same_target);
                let expected = format!(
                    "1 warned · {n} retried via Nix · 0 repeated · {} unclear",
                    1 - n
                );
                assert_eq!(policy.audit().unwrap(), expected);
                // The full file before the current one counts too.
                let log = path.with_file_name(hook::AUDIT);
                let old = path.with_file_name(hook::AUDIT_OLD);
                fs::rename(&log, &old).unwrap();
                assert_eq!(policy.audit().unwrap(), expected);
                fs::rename(&old, &log).unwrap();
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
