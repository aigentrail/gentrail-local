//! Pure hook rule schema, CEL compilation, bounded input reading, and
//! generated test-rule tracking types.
use gentrail_cel::{Condition, Matcher};
use gentrail_core::agent::ToolClass;
use gentrail_core::analysis::{Operation, TestEnvironment};
use gentrail_core::test_signal::{ExactTest, Tool, direct, python3};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::io::Read;

pub(crate) const INPUT_MAX: u64 = 1 << 20;
const RULES_MAX: usize = 64;
pub(crate) const AUDIT_MAX: u64 = 8 << 20;
pub(crate) const AUDIT: &str = "hook-events.jsonl";
/// The full audit file before the current one.
pub(crate) const AUDIT_OLD: &str = "hook-events.old.jsonl";

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum Action {
    #[default]
    Allow,
    Log,
    Warn,
    Block,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules<'a> {
    #[serde(borrow)]
    rules: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(default)]
    name: String,
    #[serde(default)]
    message: String,
    action: Action,
    condition: Value,
    #[serde(default = "enabled")]
    enabled: bool,
}

fn enabled() -> bool {
    true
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
    pub session: u64,
    pub target: Option<u64>,
    pub time: i64,
    pub wrapped: bool,
}

pub(crate) fn read_bounded(input: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input
        .take(INPUT_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read hook input")?;
    if bytes.len() as u64 > INPUT_MAX {
        return Err("hook input limit exceeded".into());
    }
    Ok(bytes)
}

pub(crate) fn operation(tool_name: &str, tool_input: &Value) -> Operation {
    let class = ToolClass::from_name(tool_name);
    Operation::detect(class, Some(tool_input))
}

/// What a rule can read about a tool call, except `pii_detected`. The replay
/// uses this too, so a rule finds in the history what it would find live.
pub(crate) fn rule_event(
    codex: bool,
    tool_name: &str,
    tool_input: &Value,
    session_json: Value,
) -> Value {
    let operation = operation(tool_name, tool_input);
    let exact = ExactTest::detect(operation, Some(tool_input));
    let mut event = json!({
        "codex": codex,
        "direct_python3": python3(Some(tool_input)),
        "direct_test": direct(operation),
        "event_type": "tool_call",
        "hook_event_name": "PreToolUse",
        "session": session_json,
        "tool_input": tool_input,
        "tool_name": tool_name,
    });
    for test in ExactTest::ALL {
        event[test.field()] = json!(exact == Some(test));
    }
    event
}

/// Accepts a file only if every rule can be read. Edits and restores use this,
/// so they never rewrite or add what the hook would skip.
pub(crate) fn validate(rules: &[u8]) -> Result<(), String> {
    for entry in compile(rules)? {
        entry
            .rule
            .map_err(|reason| format!("{}: {reason}", entry.label))?;
    }
    Ok(())
}

/// For each rule in the file, why the hook can't read it.
pub(crate) fn unreadable(rules: &[u8]) -> Result<Vec<Option<String>>, String> {
    let entries = compile(rules)?.into_iter();
    Ok(entries.map(|entry| entry.rule.err()).collect())
}

pub(crate) type Compiled = (Action, String, Matcher, Option<Tag>);

/// A rule in the file.
pub(crate) struct Entry {
    /// Its name, or its position if it has no usable one.
    pub(crate) label: String,
    pub(crate) enabled: bool,
    /// `None` for a rule that is switched off.
    pub(crate) rule: Result<Option<Compiled>, String>,
}

pub(crate) fn compile(rules: &[u8]) -> Result<Vec<Entry>, String> {
    let file: Rules<'_> =
        serde_json::from_slice(rules).map_err(|_| "it is not a valid list of rules")?;
    if file.rules.len() > RULES_MAX {
        return Err(format!("it has more than {RULES_MAX} rules"));
    }
    Ok(file
        .rules
        .into_iter()
        .enumerate()
        .map(|(index, raw)| {
            let fields = serde_json::from_str::<Value>(raw.get()).unwrap_or_default();
            let label = fields["name"]
                .as_str()
                .filter(|name| !name.trim().is_empty() && explains(name, 128))
                .map_or_else(
                    || format!("rule {}", index + 1),
                    |name| format!("rule \"{name}\""),
                );
            Entry {
                label,
                enabled: fields["enabled"] != false,
                rule: compile_rule(raw),
            }
        })
        .collect())
}

fn explains(text: &str, max: usize) -> bool {
    text.len() <= max && !text.chars().any(char::is_control)
}

fn compile_rule(raw: &RawValue) -> Result<Option<Compiled>, String> {
    let rule: Rule = serde_json::from_str(raw.get())
        .map_err(|_| "it has an unknown, missing or invalid field")?;
    if !explains(&rule.name, 128) || !explains(&rule.message, 512) {
        return Err("its name or message is too long or has control characters".into());
    }
    let condition = rule.condition.as_object().ok_or("invalid condition")?;
    if condition.keys().any(|key| {
        !matches!(
            key.as_str(),
            "cel" | "event_type" | "operator" | "field_checks" | "quota"
        )
    }) {
        return Err("unknown field in the condition".into());
    }
    let mut condition: Condition =
        serde_json::from_value(rule.condition).map_err(|_| "invalid condition")?;
    if let Some(cel) = Tool::upgrade(&condition.cel) {
        condition.cel = cel;
    }
    if !condition.operator.is_empty()
        && !condition.operator.eq_ignore_ascii_case("AND")
        && !condition.operator.eq_ignore_ascii_case("OR")
    {
        return Err("invalid operator in the condition".into());
    }
    if !rule.enabled {
        return Ok(None);
    }
    let tag = Tag::parse(&rule.name);
    let matcher = Matcher::new(&condition)?;
    let reason = if !rule.message.trim().is_empty() {
        rule.message
    } else if !rule.name.trim().is_empty() {
        rule.name
    } else {
        "Review the proposed tool call against the configured safety policy.".into()
    };
    Ok(Some((rule.action, reason, matcher, tag)))
}
