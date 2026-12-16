//! User-wide protection hooks are independent of scoped rule enforcement.
use crate::{
    hook,
    hook_files::Target,
    hooks::{self, Action, Agent, State},
    pii, presidio,
    scope::Scope,
};

use serde_json::{Value, json};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

const MARKER: &str = " # gentrail-protection-v1";
const BLOCKED: &str =
    "Gentrail withheld sensitive or uncheckable text. Remove sensitive values before retrying.";

#[path = "verify.rs"]
mod verification;
pub use verification::verify;

pub fn configure(
    agent: Agent,
    action: Action,
    home_override: Option<&Path>,
) -> Result<State, String> {
    let mut plans = Vec::new();
    let state = prepare(agent, action, home_override, &mut plans)?;
    crate::hook_files::commit(&plans, || Ok(()))?;
    Ok(state)
}

pub(crate) fn enable_missing(
    agents: &[Agent],
    home_override: Option<&Path>,
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut plans = Vec::new();
    for &agent in agents {
        if agent == Agent::Omp
            && agents.contains(&Agent::Pi)
            && home_override.is_none()
            && std::env::var_os("PI_CODING_AGENT_DIR").is_some()
        {
            continue;
        }
        let status = configure(agent, Action::Status, home_override)?;
        match status {
            State::Configured => continue,
            State::Modified => {
                return Err(format!(
                    "Review {} in Agent hooks before enabling protection.",
                    agent.label()
                ));
            }
            State::Absent => {}
        }
        prepare(agent, Action::Install, home_override, &mut plans)
            .map_err(|error| format!("{}: {error}", agent.label()))?;
    }
    crate::hook_files::commit(&plans, finish)
}

fn prepare(
    agent: Agent,
    action: Action,
    home_override: Option<&Path>,
    plans: &mut Vec<crate::hook_files::Plan>,
) -> Result<State, String> {
    let (home, path) = paths(agent, home_override)?;
    let Some(target) = Target::open(&path, action == Action::Install, action != Action::Status)?
    else {
        return Ok(State::Absent);
    };
    let before = target.read()?;
    let (state, after) = if matches!(agent, Agent::Pi | Agent::Omp) {
        crate::protection::update(before.as_deref(), agent, action, &home)?
    } else {
        json_update(agent, action, &home, before.as_deref())?
    };
    if action != Action::Status {
        plans.push((target, before, after));
    }
    Ok(state)
}
fn paths(agent: Agent, home_override: Option<&Path>) -> Result<(PathBuf, PathBuf), String> {
    let home = home_override
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or("missing protection home")?;
    hooks::validate_path(&home)?;
    let home = home
        .canonicalize()
        .map_err(|_| "cannot resolve protection home")?;
    hooks::validate_path(&home)?;
    let mut path = hooks::target(agent, &Scope::User, &home, home_override.is_none())?;
    if matches!(agent, Agent::Pi | Agent::Omp) {
        path.set_file_name("gentrail-protection.js");
    }
    Ok((home, path))
}

fn checks(agent: Agent) -> &'static [Check] {
    use Check::*;
    match agent {
        Agent::Claude => &[Prompt, Input, Bash, ReadFile],
        Agent::Codex => &[Prompt, Input, Output],
        Agent::Agy => &[Invocation, AgyInput, AgyOutput],
        Agent::Pi | Agent::Omp => &[],
    }
}
fn json_update(
    agent: Agent,
    action: Action,
    home: &Path,
    before: Option<&[u8]>,
) -> Result<(State, Option<Vec<u8>>), String> {
    use Check::*;
    let checks = checks(agent);
    let executable = std::env::current_exe().map_err(|_| "cannot locate Gentrail")?;
    hooks::validate_path(&executable)?;
    let command = |argument: &str| -> Result<String, String> {
        Ok(format!(
            "exec {} guard {argument} {}{MARKER}",
            hooks::quote(&executable)?,
            hooks::quote(home)?
        ))
    };
    if agent == Agent::Agy {
        let mut definition = json!({});
        for &check in checks {
            let (event, arg, _) = check.binding();
            let handler = json!({"type":"command","command":command(arg)?,"timeout":3});
            definition[event] = if matches!(check, Invocation) {
                json!([handler])
            } else {
                json!([{"matcher":"*","hooks":[handler]}])
            };
        }
        let update =
            hooks::agy_settings(before, action, "gentrail-protection-v1", &definition, &[])?;
        if action == Action::Status {
            return Ok((update.state, None));
        }
        return Ok((
            if action == Action::Install {
                State::Configured
            } else {
                State::Absent
            },
            update.bytes,
        ));
    }
    let mut root: Value = match before {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| "invalid agent JSON")?,
        None => json!({}),
    };
    let object = root.as_object_mut().ok_or("invalid agent settings")?;
    let disabled = object.get("disableAllHooks") == Some(&Value::Bool(true));
    if disabled && action == Action::Install {
        return Err("Hooks are disabled in agent settings".into());
    }
    let groups = object
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("invalid hooks")?;
    let mut found = 0;
    let marked = groups
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|group| group["hooks"].as_array())
        .flatten()
        .filter(|h| h["command"].as_str().is_some_and(|s| s.ends_with(MARKER)))
        .count();
    for &check in checks {
        let (event, argument, matcher) = check.binding();
        let command = command(argument)?;
        let mut expected = json!({"hooks":[{"type":"command","command":command,"timeout":3}]});
        if let Some(matcher) = matcher {
            expected["matcher"] = json!(matcher);
        }
        if action != Action::Install && !groups.contains_key(event) {
            continue;
        }
        let entries = groups
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("invalid hook group")?;
        let present = entries.iter().position(|group| *group == expected);
        if let Some(index) = present {
            entries.remove(index);
            found += 1;
        }
        if action == Action::Install {
            entries.push(expected);
        }
        if present.is_some() && entries.is_empty() {
            groups.remove(event);
        }
    }
    if groups.is_empty() {
        object.remove("hooks");
    }
    if found != marked {
        return if action == Action::Status {
            Ok((State::Modified, None))
        } else {
            Err("Review changed protection hooks in agent settings before continuing".into())
        };
    }
    let state = match found {
        0 => State::Absent,
        n if n == checks.len() && !disabled => State::Configured,
        _ => State::Modified,
    };
    if action == Action::Status
        || (action == Action::Remove && found == 0)
        || (action == Action::Install && state == State::Configured)
    {
        return Ok((state, before.map(<[u8]>::to_vec)));
    }
    let mut bytes =
        serde_json::to_vec_pretty(&root).map_err(|_| "cannot encode protection hooks")?;
    bytes.push(b'\n');
    Ok((
        if action == Action::Install {
            State::Configured
        } else {
            State::Absent
        },
        Some(bytes),
    ))
}

// Pin the response contract in the installed command, not in untrusted stdin.
// In particular a generic block does not hide a Claude PostToolUse result.
#[derive(Clone, Copy)]
pub enum Check {
    Prompt,
    Input,
    Output,
    Bash,
    ReadFile,
    Invocation,
    AgyInput,
    AgyOutput,
}

impl Check {
    fn binding(self) -> (&'static str, &'static str, Option<&'static str>) {
        match self {
            Self::Invocation => ("PreInvocation", "invocation", None),
            Self::AgyInput => ("PreToolUse", "agy-input", None),
            Self::AgyOutput => ("PostToolUse", "agy-output", None),
            Self::Prompt => ("UserPromptSubmit", "prompt", None),
            Self::Input => ("PreToolUse", "input", None),
            Self::Output => ("PostToolUse", "output", None),
            Self::Bash => ("PostToolUse", "bash", Some("Bash")),
            Self::ReadFile => ("PostToolUse", "read", Some("Read")),
        }
    }

    pub fn parse(name: &str) -> Result<Self, String> {
        [
            Self::Prompt,
            Self::Input,
            Self::Output,
            Self::Bash,
            Self::ReadFile,
            Self::Invocation,
            Self::AgyInput,
            Self::AgyOutput,
        ]
        .into_iter()
        .find(|check| check.binding().1 == name)
        .ok_or_else(|| "invalid protection event".into())
    }

    pub fn run(self, home: &Path, input: &mut impl Read) -> Option<Value> {
        let (event, _, matcher) = self.binding();
        let payload = hook::read_bounded(input)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let agy = matches!(self, Self::Invocation | Self::AgyInput | Self::AgyOutput);
        if let Some(payload) = payload
            && payload[if agy {
                "hookEventName"
            } else {
                "hook_event_name"
            }] == event
            && matcher.is_none_or(|name| payload["tool_name"] == name)
        {
            let allowed = match self {
                Self::Prompt => payload["prompt"]
                    .as_str()
                    .is_some_and(|text| safe(home, text)),
                Self::Invocation => payload["lastUserInput"]
                    .as_str()
                    .is_some_and(|text| safe(home, text)),
                Self::AgyInput => safe_value(home, &payload["toolCall"]["args"]),
                Self::AgyOutput => payload["result"]
                    .as_str()
                    .is_some_and(|text| safe(home, text)),
                Self::Input => safe_value(home, &payload["tool_input"]),
                _ => safe_value(home, &payload["tool_response"]),
            };
            if allowed {
                return agy.then(|| json!({}));
            }
        }
        Some(match self {
            Self::Invocation => {
                json!({"terminationBehavior":"terminate","injectSteps":[{"errorMessage":{"userMessage":BLOCKED}}]})
            }
            Self::AgyInput => json!({"decision":"deny","reason":BLOCKED}),
            Self::AgyOutput => json!({"overwriteResult":BLOCKED}),
            Self::Prompt | Self::Output => json!({"decision":"block","reason":BLOCKED}),
            Self::Input => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":BLOCKED}})
            }
            Self::Bash => replacement(
                json!({"stdout":BLOCKED,"stderr":"","interrupted":false,"isImage":false}),
            ),
            Self::ReadFile => replacement(
                json!({"type":"text","file":{"filePath":"[withheld]","content":BLOCKED,"numLines":1,"startLine":1,"totalLines":1}}),
            ),
        })
    }
}

fn replacement(output: Value) -> Value {
    json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":output}})
}

fn safe_value(home: &Path, value: &Value) -> bool {
    match value {
        Value::String(text) => safe(home, text),
        Value::Null => false,
        _ => {
            // Scan decoded strings together in one bounded detector request. JSON escaping
            // otherwise hides multiline secrets and changes token boundaries.
            let mut text = String::new();
            append_text(value, &mut text);
            safe(home, &text)
        }
    }
}

// Parsed JSON is limited to one MiB and serde_json's default recursion limit.
fn append_text(value: &Value, text: &mut String) {
    match value {
        Value::Array(items) => {
            for item in items {
                append_text(item, text)
            }
        }
        Value::Object(fields) => {
            for (key, value) in fields {
                text.push_str(key);
                text.push('=');
                append_text(value, text)
            }
        }
        Value::String(s) => {
            text.push_str(s);
            text.push('\n')
        }
        _ => {
            text.push_str(&value.to_string());
            text.push('\n')
        }
    }
}

fn safe(home: &Path, text: &str) -> bool {
    let check = || -> Result<bool, String> {
        if pii::detect(text)?
            .iter()
            .any(|f| f.kind != pii::Kind::Placeholder)
        {
            return Ok(false);
        }
        let settings = presidio::Settings::read(home)?;
        if !settings.hooks {
            return Ok(true);
        }
        let client = presidio::Client::with_timeout(&settings.origin, Duration::from_millis(250))?;
        Ok(client
            .detect(text)?
            .iter()
            .all(|f| f.kind == pii::Kind::Placeholder))
    };
    check().unwrap_or(false)
}
