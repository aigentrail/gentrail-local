//! Probe the pinned CLI directly. Never execute shell text or JS from a user's settings.
use super::*;
use crate::{hooks::Selection, protection::Mode};
use std::io::Write;
use std::process::{Command, Stdio};

const CLEAN: &str = "hello world";
const SENSITIVE: &str = "sample@example.com";

fn results(
    selection: Option<Selection>,
    home: Option<&Path>,
) -> Vec<(Agent, Result<Mode, &'static str>)> {
    Agent::ALL
        .into_iter()
        .filter_map(|agent| {
            if matches!(selection,Some(Selection::One(wanted)) if agent!=wanted) {
                return None;
            }
            let result = match configure(agent, Action::Status, home) {
                Ok(State::Configured) => probe(agent, home),
                Ok(State::Absent) if selection.is_none() => return None,
                Ok(State::Absent) => Err("not installed"),
                _ => Err("modified, disabled or unreadable settings"),
            };
            Some((agent, result))
        })
        .collect()
}

pub(crate) fn verification_summary(home: Option<&Path>) -> String {
    let checks = results(None, home);
    if checks.is_empty() {
        return "No protection installed. Open Manage agent hooks.".into();
    }
    let failures = checks
        .iter()
        .filter_map(|(agent, result)| {
            result
                .as_ref()
                .err()
                .map(|reason| format!("{}: {reason}", agent.label()))
        })
        .collect::<Vec<_>>();
    if failures.is_empty() {
        format!(
            "Verified {} locally. Restart and review trust. Loading is not tested.",
            checks.len()
        )
    } else {
        failures.join("\n")
    }
}

pub fn verify(selection: Option<Selection>, home: Option<&Path>) -> Result<(Value, bool), String> {
    let checks = results(selection, home);
    let passed = !checks.is_empty() && checks.iter().all(|(_, result)| result.is_ok());
    let results = checks
        .into_iter()
        .map(|(agent, result)| match result {
            Ok(mode) => json!({"agent":agent,"mode":mode,"passed":true}),
            Err(reason) => json!({"agent":agent,"passed":false,"reason":reason}),
        })
        .collect::<Vec<_>>();
    let next = if passed {
        "Restart agents and review hook trust. Agent loading is not tested."
    } else {
        "Review protection in Agent hooks, then retry."
    };
    Ok((
        json!({"passed":passed,"checks":results,"scope":"installed configuration and local CLI only","next":next}),
        passed,
    ))
}

fn probe(agent: Agent, home_override: Option<&Path>) -> Result<Mode, &'static str> {
    let (home, path) = paths(agent, home_override).map_err(|_| "invalid protection home")?;
    let mut events = checks(agent);
    if matches!(agent, Agent::Pi | Agent::Omp) {
        let error = "stale or modified extension";
        let bytes = Target::open(&path, false, false)
            .map_err(|_| error)?
            .ok_or(error)?
            .read()
            .map_err(|_| error)?
            .ok_or(error)?;
        let mode = crate::protection::verified_mode(&bytes, &home).map_err(|_| error)?;
        if mode != Mode::Block {
            let command = if mode == Mode::Redact {
                "redact"
            } else {
                "pii"
            };
            for text in [CLEAN, SENSITIVE] {
                let out = invoke(
                    Command::new(executable()?).args([command, "-"]),
                    text.as_bytes(),
                )?;
                let changed = if mode == Mode::Redact {
                    !out.is_empty() && !out.contains(text)
                } else {
                    !serde_json::from_str::<Value>(&out)
                        .ok()
                        .and_then(|v| v["findings"].as_array().map(Vec::is_empty))
                        .ok_or("invalid detection response")?
                };
                if changed != (text == SENSITIVE) {
                    return Err("unexpected detection result");
                }
            }
            return Ok(mode);
        }
        events = checks(Agent::Codex);
    }
    for &event in events {
        for text in [CLEAN, SENSITIVE] {
            let payload = sample(event, text);
            let out = invoke(
                Command::new(executable()?)
                    .args(["guard", event.binding().1])
                    .arg(&home),
                payload.to_string().as_bytes(),
            )?;
            let response = if out.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&out).map_err(|_| "invalid guard response")?
            };
            let ok = if text == CLEAN {
                if agent == Agent::Agy {
                    response == json!({})
                } else {
                    out.is_empty()
                }
            } else {
                withheld(event, &response) && !out.contains(text)
            };
            if !ok {
                return Err(if text == CLEAN {
                    "clean sample rejected. Check Presidio if enabled"
                } else {
                    "sensitive sample not withheld"
                });
            }
        }
    }
    Ok(Mode::Block)
}

fn executable() -> Result<PathBuf, &'static str> {
    std::env::current_exe().map_err(|_| "cannot locate Gentrail")
}
fn invoke(command: &mut Command, input: &[u8]) -> Result<String, &'static str> {
    let error = "could not run protection check";
    let mut child = command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| error)?;
    let sent = child.stdin.take().ok_or(error)?.write_all(input);
    let output = child.wait_with_output().map_err(|_| error)?;
    if sent.is_err() || !output.status.success() {
        return Err(error);
    }
    String::from_utf8(output.stdout).map_err(|_| error)
}
fn sample(check: Check, text: &str) -> Value {
    use Check::*;
    match check {
        Invocation => json!({"hookEventName":"PreInvocation","lastUserInput":text}),
        AgyInput => json!({"hookEventName":"PreToolUse","toolCall":{"args":{"text":text}}}),
        AgyOutput => json!({"hookEventName":"PostToolUse","result":text}),
        Prompt => json!({"hook_event_name":"UserPromptSubmit","prompt":text}),
        Input => json!({"hook_event_name":"PreToolUse","tool_input":{"text":text}}),
        Output | Bash | ReadFile => {
            json!({"hook_event_name":"PostToolUse","tool_name":check.binding().2.unwrap_or("shell"),"tool_response":{"text":text}})
        }
    }
}
fn withheld(check: Check, out: &Value) -> bool {
    use Check::*;
    match check {
        Invocation => out["terminationBehavior"] == "terminate",
        AgyInput => out["decision"] == "deny",
        AgyOutput => out["overwriteResult"] == BLOCKED,
        Prompt | Output => out["decision"] == "block",
        Input => out["hookSpecificOutput"]["permissionDecision"] == "deny",
        Bash => out["hookSpecificOutput"]["updatedToolOutput"]["stdout"] == BLOCKED,
        ReadFile => out["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"] == BLOCKED,
    }
}
