//! Hooks written by the earlier `gentrail-cli` binary.
//!
//! Both command line tools install to `~/.local/bin/gentrail`, so an upgrade
//! leaves agent settings that still run `gentrail guard hook --config FILE`.
//! Agents treat exit status 2 as a refusal, so rejecting that command would
//! block every tool call, including the ones needed to finish the upgrade.
use gentrail_saas::saas::should_warn_unreachable_once;
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};

const COMMAND: &str = " guard hook --config ";
const DECIDE_PATH: &str = "/api/v1/decide";
const INPUT_BYTES_MAX: u64 = 1 << 20;
const CONNECTION_BYTES_MAX: u64 = 64 << 10;
/// From this version on, a saved `block` is the person's own choice.
const OUTAGE_POLICY_CHOSEN: u64 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    /// Allowed. The text is for the person and appears once per session.
    Notice(String),
    Block(String),
}

/// Answers one event sent by an earlier hook. Nothing is checked or uploaded.
/// Calls go ahead unless the saved connection asks to block when Gentrail
/// cannot check them.
pub fn answer(config: Option<&Path>, home: Option<&Path>, input: &mut impl Read) -> Outcome {
    let event = read_json(input, INPUT_BYTES_MAX).unwrap_or_default();
    // Only this event can stop a call. The others report finished work.
    if event["hook_event_name"] != "PreToolUse" {
        return Outcome::Allow;
    }
    let connection = config
        .and_then(|path| std::fs::File::open(path).ok())
        .and_then(|mut file| read_json(&mut file, CONNECTION_BYTES_MAX))
        .unwrap_or_default();
    let command = setup_command(&connection);
    if blocks_when_unchecked(&connection) {
        return Outcome::Block(format!(
            "Gentrail was updated and this older hook can no longer check tool calls. Your settings block unchecked calls. Run this in your own terminal to reconnect: {command}"
        ));
    }
    let session = event["session_id"].as_str().unwrap_or_default();
    if home.is_some_and(|home| should_warn_unreachable_once(home, &format!("legacy:{session}"))) {
        return Outcome::Notice(format!(
            "Gentrail was updated and this older hook no longer checks or records tool calls. They go ahead. To reconnect, run: {command}"
        ));
    }
    Outcome::Allow
}

fn read_json(input: &mut impl Read, limit: u64) -> Option<Value> {
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > limit {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// The saved server, when it is a plain HTTPS origin that is safe to print in
/// a command the person may paste.
fn server(connection: &Value) -> Option<&str> {
    let endpoint = connection["endpoint"].as_str()?;
    let origin = endpoint.strip_suffix(DECIDE_PATH).unwrap_or(endpoint);
    let host = origin.strip_prefix("https://")?;
    (!host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':')))
    .then_some(origin)
}

fn setup_command(connection: &Value) -> String {
    let agent = match connection["client"].as_str() {
        Some("codex") => "codex",
        _ => "claude",
    };
    let url = server(connection)
        .map(|server| format!(" --url {server}"))
        .unwrap_or_default();
    format!("gentrail setup --agent {agent}{url}")
}

/// Hosted connections saved before the policy was versioned all say `block`,
/// because it was the only value. Those never recorded a choice.
fn blocks_when_unchecked(connection: &Value) -> bool {
    let chosen = connection["outage_policy_version"]
        .as_u64()
        .is_some_and(|version| version >= OUTAGE_POLICY_CHOSEN);
    let hosted = server(connection).is_some_and(|origin| {
        let host = origin.trim_start_matches("https://");
        let host = host.split(':').next().unwrap_or(host);
        host == "gentrail.ai" || host.ends_with(".gentrail.ai")
    });
    connection["when_unreachable"] == "block" && (chosen || !hosted)
}

/// Removes earlier hooks that run `executable`, whose command line no longer
/// has that hook. Hooks for another installed binary still work and stay.
/// Returns `None` when there is nothing to remove or the shape is unfamiliar,
/// so the caller's own validation reports malformed settings.
pub(crate) fn without_hooks(settings: &[u8], executable: &Path) -> Option<Vec<u8>> {
    let executable = executable.canonicalize().ok()?;
    let mut root: Value = serde_json::from_slice(settings).ok()?;
    let hooks = root.get_mut("hooks")?.as_object_mut()?;
    let mut removed = false;
    for groups in hooks.values_mut().filter_map(Value::as_array_mut) {
        groups.retain_mut(|group| {
            let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = handlers.len();
            handlers.retain(|handler| !runs(handler, &executable));
            removed |= handlers.len() != before;
            handlers.len() == before || !handlers.is_empty()
        });
    }
    if !removed {
        return None;
    }
    hooks.retain(|_, groups| groups.as_array().is_none_or(|groups| !groups.is_empty()));
    if hooks.is_empty() {
        root.as_object_mut()?.remove("hooks");
    }
    let mut bytes = serde_json::to_vec_pretty(&root).ok()?;
    bytes.push(b'\n');
    Some(bytes)
}

fn runs(handler: &Value, executable: &Path) -> bool {
    handler["type"] == "command"
        && handler["command"]
            .as_str()
            .and_then(|command| command.split_once(COMMAND))
            .and_then(|(program, _)| program.strip_prefix('\'')?.strip_suffix('\''))
            // The earlier installer quoted an apostrophe as '"'"'.
            .map(|program| PathBuf::from(program.replace("'\"'\"'", "'")))
            .and_then(|program| program.canonicalize().ok())
            .is_some_and(|program| program == executable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Exhaustive: An upgrade never turns an unrecorded default into a refusal and never drops a chosen one.
    #[test]
    fn only_a_recorded_choice_blocks_unchecked_calls() {
        let hosted = "https://dev.gentrail.ai/api/v1/decide";
        let private = "https://gentrail.example.com/api/v1/decide";
        for (endpoint, policy, version, blocks) in [
            (hosted, "allow", 2, false),
            (hosted, "block", 0, false),
            (hosted, "block", 2, true),
            (private, "block", 0, true),
            (private, "allow", 2, false),
            ("https://notgentrail.ai", "block", 0, true),
        ] {
            let connection = json!({"endpoint":endpoint,"when_unreachable":policy,"outage_policy_version":version});
            assert_eq!(blocks_when_unchecked(&connection), blocks, "{connection}");
        }
        assert!(!blocks_when_unchecked(&Value::Null));
    }

    // Exhaustive: Only a bare HTTPS origin may reach a command the person is told to paste.
    #[test]
    fn printed_command_never_repeats_an_unsafe_server() {
        for (endpoint, suffix) in [
            (
                "https://dev.gentrail.ai/api/v1/decide",
                " --url https://dev.gentrail.ai",
            ),
            ("https://x.test:8443", " --url https://x.test:8443"),
            ("https://x.test/$(touch y)/api/v1/decide", ""),
            ("https://x.test;id", ""),
            ("http://127.0.0.1:9/api/v1/decide", ""),
            ("https://", ""),
        ] {
            assert_eq!(
                setup_command(&json!({"client":"codex","endpoint":endpoint})),
                format!("gentrail setup --agent codex{suffix}")
            );
        }
    }
}
