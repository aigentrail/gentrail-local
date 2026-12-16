//! User-wide protection hooks are independent of scoped rule enforcement.
use crate::{
    activity::{self, Event},
    hook,
    hook_files::Target,
    hooks::{self, Action, Agent, State},
    pii, presidio,
    protection::Mode,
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
pub(crate) use verification::verification_summary;
pub use verification::verify;

pub fn ask(
    agent: Agent,
    home: Option<&Path>,
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut plans = Vec::new();
    prepare(agent, Action::Install, Mode::Ask, home, &mut plans)?;
    crate::hook_files::commit(&plans, finish)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Block,
    Ask,
}

pub fn tokenize(agent: Agent, home: Option<&Path>) -> Result<(), String> {
    let (root, _) = paths(agent, home)?;
    crate::protection::set_mode(
        agent,
        &root,
        home.is_none(),
        crate::protection::Mode::Tokenize,
        || Ok(()),
    )
}

#[derive(serde::Serialize)]
pub struct Dashboard {
    pub days: u8,
    pub agents: Vec<AgentActivity>,
    pub rule_blocks: u64,
}
#[derive(serde::Serialize)]
pub struct AgentActivity {
    pub agent: Agent,
    pub health: Health,
    pub counts: activity::Counts,
}
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Off,
    Review,
    Stale,
    Legacy,
    Ask,
    Block,
    Warn,
    Redact,
    Tokenize,
}

impl Health {
    pub(crate) fn mode(&self) -> Option<Mode> {
        Some(match self {
            Self::Off => Mode::Off,
            Self::Ask => Mode::Ask,
            Self::Block => Mode::Block,
            Self::Warn => Mode::Warn,
            Self::Redact => Mode::Redact,
            Self::Tokenize => Mode::Tokenize,
            Self::Review | Self::Stale | Self::Legacy => return None,
        })
    }
}

pub(crate) fn change_mode(agent: Agent, home: Option<&Path>, mode: Mode) -> Result<(), String> {
    if !mode.supported_by(agent) || health(agent, home)?.mode().is_none() {
        return Err("Review this agent’s protection before changing modes.".into());
    }
    if matches!(agent, Agent::Pi | Agent::Omp) {
        let (root, _) = paths(agent, home)?;
        return crate::protection::set_mode(agent, &root, home.is_none(), mode, || Ok(()));
    }
    let action = match mode {
        Mode::Ask => return ask(agent, home, || Ok(())),
        Mode::Off => Action::Remove,
        _ => Action::Install,
    };
    configure(agent, action, home).map(|_| ())
}

pub fn dashboard(home: Option<&Path>) -> Result<Dashboard, String> {
    let root = home
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or("missing protection home")?;
    let mut summary = activity::read(&root)?;
    let agents = Agent::ALL
        .into_iter()
        .map(|agent| AgentActivity {
            agent,
            health: health(agent, home).unwrap_or(Health::Review),
            counts: summary.agents.remove(&agent).unwrap_or_default(),
        })
        .collect();
    Ok(Dashboard {
        days: 7,
        agents,
        rule_blocks: summary.rule_blocks,
    })
}
fn health(agent: Agent, home: Option<&Path>) -> Result<Health, String> {
    let (root, path) = paths(agent, home)?;
    let Some(target) = Target::open(&path, false, false)? else {
        return Ok(Health::Off);
    };
    let Some(bytes) = target.read()? else {
        return Ok(Health::Off);
    };
    if matches!(agent, Agent::Pi | Agent::Omp) {
        let mode = match crate::protection::verified_mode(&bytes, &root) {
            Ok(mode) => mode,
            Err(_) => {
                crate::protection::rebind(&bytes, agent, &root)?;
                return Ok(Health::Stale);
            }
        };
        if !crate::protection::tracks(&bytes, agent) {
            return Ok(Health::Legacy);
        }
        return Ok(match mode {
            Mode::Off => Health::Off,
            Mode::Warn => Health::Warn,
            Mode::Block => Health::Block,
            Mode::Ask => Health::Ask,
            Mode::Redact => Health::Redact,
            Mode::Tokenize => Health::Tokenize,
        });
    }
    let (state, _, health) =
        json_update(agent, Action::Status, &root, Some(&bytes), Policy::Block)?;
    Ok(match state {
        State::Absent => Health::Off,
        State::Modified if rebind_json(agent, &root, &bytes).is_ok() => Health::Stale,
        State::Modified => Health::Review,
        State::Configured => health,
    })
}

const UNSAFE_REPAIR: &str = "Cannot repair this protection hook. Review its settings manually.";

/// Replace only the executable in a complete set of generated protection commands.
/// Never run or resolve the old path. Revalidate the entire result before writing.
fn rebind_json(agent: Agent, home: &Path, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut root: Value = serde_json::from_slice(bytes).map_err(|_| UNSAFE_REPAIR)?;
    let key = if agent == Agent::Agy {
        "gentrail-protection-v1"
    } else {
        "hooks"
    };
    let groups = root
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .ok_or(UNSAFE_REPAIR)?;
    let executable = hooks::executable_path()?;
    let current = hooks::quote(&executable)?;
    let mut previous = None;
    let mut changed = 0;
    for (event, entries) in groups {
        for entry in entries.as_array_mut().ok_or(UNSAFE_REPAIR)? {
            let handler = if agent == Agent::Agy && event == "PreInvocation" {
                Some(entry)
            } else {
                entry.pointer_mut("/hooks/0")
            };
            let Some(value) = handler.and_then(|h| h.get_mut("command")) else {
                continue;
            };
            let Some(command) = value.as_str().filter(|s| s.ends_with(MARKER)) else {
                continue;
            };
            let (quoted, rest) = command
                .strip_prefix("exec '")
                .and_then(|s| s.split_once("' guard "))
                .ok_or(UNSAFE_REPAIR)?;
            let path = PathBuf::from(quoted.replace("'\\''", "'"));
            hooks::validate_path(&path)?;
            if hooks::quote(&path)? != format!("'{quoted}'")
                || path == executable
                || previous.as_ref().is_some_and(|old| old != &path)
            {
                return Err(UNSAFE_REPAIR.into());
            }
            previous = Some(path);
            *value = Value::String(format!("exec {current} guard {rest}"));
            changed += 1;
        }
    }
    if changed != checks(agent).len() {
        return Err(UNSAFE_REPAIR.into());
    }
    let mut after = serde_json::to_vec_pretty(&root).map_err(|_| UNSAFE_REPAIR)?;
    after.push(b'\n');
    match json_update(agent, Action::Status, home, Some(&after), Policy::Block)? {
        (State::Configured, _, Health::Ask | Health::Block) => Ok(after),
        _ => Err(UNSAFE_REPAIR.into()),
    }
}

pub fn repair(agent: Agent, home: Option<&Path>) -> Result<(), String> {
    let (root, path) = paths(agent, home)?;
    let target = Target::open(&path, false, true)?.ok_or(UNSAFE_REPAIR)?;
    let before = target.read()?.ok_or(UNSAFE_REPAIR)?;
    let after = if matches!(agent, Agent::Pi | Agent::Omp) {
        crate::protection::rebind(&before, agent, &root)?
    } else {
        if matches!(
            json_update(agent, Action::Status, &root, Some(&before), Policy::Block)?,
            (State::Configured, _, Health::Ask | Health::Block)
        ) {
            return Ok(());
        }
        rebind_json(agent, &root, &before)?
    };
    crate::hook_files::commit(&[(target, Some(before), Some(after))], || Ok(()))
}

pub fn configure(
    agent: Agent,
    action: Action,
    home_override: Option<&Path>,
) -> Result<State, String> {
    let mut plans = Vec::new();
    let state = prepare(agent, action, Mode::Block, home_override, &mut plans)?;
    crate::hook_files::commit(&plans, || Ok(()))?;
    Ok(state)
}

pub(crate) fn enable_missing(
    choices: &[(Agent, Mode)],
    home_override: Option<&Path>,
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut plans = Vec::new();
    for &(agent, mode) in choices {
        if mode == Mode::Off {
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
        prepare(agent, Action::Install, mode, home_override, &mut plans)
            .map_err(|error| format!("{}: {error}", agent.label()))?;
    }
    crate::hook_files::commit(&plans, finish)
}

fn prepare(
    agent: Agent,
    action: Action,
    mode: Mode,
    home_override: Option<&Path>,
    plans: &mut Vec<crate::hook_files::Plan>,
) -> Result<State, String> {
    if !mode.supported_by(agent) || mode == Mode::Off {
        return Err(format!(
            "{} cannot use this protection mode. Use block mode instead.",
            agent.label()
        ));
    }
    let (home, path) = paths(agent, home_override)?;
    let Some(target) = Target::open(&path, action == Action::Install, action != Action::Status)?
    else {
        return Ok(State::Absent);
    };
    let before = target.read()?;
    let (state, after) = if matches!(agent, Agent::Pi | Agent::Omp) {
        crate::protection::update(before.as_deref(), agent, action, mode, &home)?
    } else {
        let (state, after, _) = json_update(
            agent,
            action,
            &home,
            before.as_deref(),
            if mode == Mode::Ask {
                Policy::Ask
            } else {
                Policy::Block
            },
        )?;
        (state, after)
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
    policy: Policy,
) -> Result<(State, Option<Vec<u8>>, Health), String> {
    use Check::*;
    let checks = checks(agent);
    let executable = hooks::executable_path()?;
    let command = |argument: &str| -> Result<String, String> {
        Ok(format!(
            "exec {} guard {argument} {}{MARKER}",
            hooks::quote(&executable)?,
            hooks::quote(home)?
        ))
    };
    let tagged = |argument: &str| command(&format!("{}:{argument}", agent.name()));
    if agent == Agent::Agy {
        let definition = |policy: Option<Policy>| -> Result<Value, String> {
            let mut definition = json!({});
            for &check in checks {
                let (event, arg, _) = check.binding();
                let command = match policy {
                    None => command(arg)?,
                    Some(Policy::Ask) if matches!(check, AgyInput) => tagged("ask-agy-input")?,
                    _ => tagged(arg)?,
                };
                let handler = json!({"type":"command","command":command,"timeout":3});
                definition[event] = if matches!(check, Invocation) {
                    json!([handler])
                } else {
                    json!([{"matcher":"*","hooks":[handler]}])
                };
            }
            Ok(definition)
        };
        let key = "gentrail-protection-v1";
        let root = before
            .map(serde_json::from_slice::<Value>)
            .transpose()
            .map_err(|_| "invalid agy hooks JSON")?
            .unwrap_or_default();
        let block = definition(Some(Policy::Block))?;
        let ask = definition(Some(Policy::Ask))?;
        let legacy = definition(None)?;
        let (installed, health) = if root[key] == ask {
            (&ask, Health::Ask)
        } else if root[key] == legacy {
            (&legacy, Health::Legacy)
        } else {
            (&block, Health::Block)
        };
        let desired = if policy == Policy::Ask { &ask } else { &block };
        let update = if action == Action::Install && installed != desired {
            let removed = hooks::agy_settings(before, Action::Remove, key, installed, &[])?;
            hooks::agy_settings(removed.bytes.as_deref(), action, key, desired, &[])?
        } else {
            hooks::agy_settings(before, action, key, installed, &[])?
        };
        let state = match action {
            Action::Status => update.state,
            Action::Install => State::Configured,
            Action::Remove => State::Absent,
        };
        return Ok((state, update.bytes, health));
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
    let mut legacy = false;
    let mut installed = Policy::Block;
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
        let group = |command: String| {
            let mut group = json!({"hooks":[{"type":"command","command":command,"timeout":3}]});
            if let Some(matcher) = matcher {
                group["matcher"] = json!(matcher);
            }
            group
        };
        if action != Action::Install && !groups.contains_key(event) {
            continue;
        }
        let entries = groups
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("invalid hook group")?;
        let block = group(tagged(argument)?);
        let ask = if agent == Agent::Claude && matches!(check, Input) {
            Some(group(tagged("ask-claude-input")?))
        } else {
            None
        };
        let old = group(command(argument)?);
        let present = entries.iter().position(|entry| {
            if Some(entry) == ask.as_ref() {
                installed = Policy::Ask;
                return true;
            }
            if *entry == old {
                legacy = true;
                return true;
            }
            *entry == block
        });
        if let Some(index) = present {
            entries.remove(index);
            found += 1;
        }
        if action == Action::Install {
            entries.push(match policy {
                Policy::Ask => ask.unwrap_or(block),
                Policy::Block => block,
            });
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
            Ok((State::Modified, None, Health::Review))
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
        || (action == Action::Install
            && !legacy
            && policy == installed
            && state == State::Configured)
    {
        let health = if legacy {
            Health::Legacy
        } else if installed == Policy::Ask {
            Health::Ask
        } else {
            Health::Block
        };
        return Ok((state, before.map(<[u8]>::to_vec), health));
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
        if policy == Policy::Ask {
            Health::Ask
        } else {
            Health::Block
        },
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

    fn parse(name: &str) -> Result<Self, String> {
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

    fn run(
        self,
        gate: Option<Gate>,
        agent: Option<Agent>,
        home: &Path,
        input: &mut impl Read,
    ) -> Option<Value> {
        let (event, _, matcher) = self.binding();
        let payload = hook::read_bounded(input)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let agy = matches!(self, Self::Invocation | Self::AgyInput | Self::AgyOutput);
        let result = payload
            .as_ref()
            .filter(|payload| {
                payload[if agy {
                    "hookEventName"
                } else {
                    "hook_event_name"
                }] == event
                    && matcher.is_none_or(|name| payload["tool_name"] == name)
            })
            .and_then(|payload| {
                let value = match self {
                    Self::Prompt => &payload["prompt"],
                    Self::Invocation => &payload["lastUserInput"],
                    Self::AgyInput => &payload["toolCall"]["args"],
                    Self::AgyOutput => &payload["result"],
                    Self::Input => &payload["tool_input"],
                    _ => &payload["tool_response"],
                };
                if gate.is_some()
                    && matches!(self, Self::Input | Self::AgyInput)
                    && !value.is_object()
                {
                    return None;
                }
                let mut text = String::new();
                let text = match value {
                    Value::String(s) => s.as_str(),
                    Value::Null => return None,
                    _ if matches!(self, Self::Prompt | Self::Invocation | Self::AgyOutput) => {
                        return None;
                    }
                    _ => {
                        append_text(value, &mut text);
                        &text
                    }
                };
                detect(home, text).ok()
            });
        let clean = result
            .as_ref()
            .is_some_and(|items| items.iter().all(|item| item.kind == pii::Kind::Placeholder));
        let request = gate.filter(|gate| {
            !clean
                && result.is_some()
                && payload
                    .as_ref()
                    .is_some_and(|value| gate.interactive(value))
        });
        if let Some(agent) = agent {
            let event = match self {
                Self::Prompt | Self::Invocation => Event::Prompt,
                Self::Input | Self::AgyInput => Event::Input,
                _ => Event::Output,
            };
            activity::record(
                home,
                agent,
                event,
                if request.is_some() {
                    activity::Action::Ask
                } else {
                    activity::Action::Block
                },
                result.as_deref(),
            );
        }
        if clean {
            return agy.then(|| json!({}));
        }
        if let Some(request) = request {
            return Some(request.response());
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

enum Gate {
    Claude,
    Agy,
    Extension,
}
impl Gate {
    fn interactive(&self, payload: &Value) -> bool {
        match self {
            // Auto and bypass modes can resolve an ask without a person.
            Self::Claude => {
                matches!(
                    payload["permission_mode"].as_str(),
                    Some("default" | "acceptEdits" | "plan")
                ) && payload["tool_name"] != "SubagentHandback"
            }
            Self::Agy | Self::Extension => true,
        }
    }
    fn response(self) -> Value {
        const QUESTION: &str = "Gentrail detected sensitive tool arguments. Allow this call once?";
        match self {
            Self::Claude => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":QUESTION}})
            }
            Self::Agy => json!({"decision":"force_ask","reason":QUESTION}),
            Self::Extension => json!({"decision":"ask"}),
        }
    }
}

pub struct Request {
    check: Check,
    gate: Option<Gate>,
}
impl Request {
    pub fn parse(name: &str) -> Result<Self, String> {
        let (check, gate) = match name {
            "ask-claude-input" => (Check::Input, Some(Gate::Claude)),
            "ask-agy-input" => (Check::AgyInput, Some(Gate::Agy)),
            "ask-input" => (Check::Input, Some(Gate::Extension)),
            "ask-prompt" => (Check::Prompt, Some(Gate::Extension)),
            "ask-output" => (Check::Output, Some(Gate::Extension)),
            _ => (Check::parse(name)?, None),
        };
        Ok(Self { check, gate })
    }
    pub fn run(self, agent: Option<Agent>, home: &Path, input: &mut impl Read) -> Option<Value> {
        self.check.run(self.gate, agent, home, input)
    }
}

fn replacement(output: Value) -> Value {
    json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":output}})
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

fn detect(home: &Path, text: &str) -> Result<Vec<pii::Finding>, String> {
    let local = pii::detect(text)?;
    if local.iter().any(|item| item.kind != pii::Kind::Placeholder) {
        return Ok(local);
    }
    let settings = presidio::Settings::read(home)?;
    if !settings.hooks {
        return Ok(local);
    }
    presidio::Client::with_timeout(&settings.origin, Duration::from_millis(250))?.detect(text)
}
