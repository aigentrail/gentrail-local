//! PreToolUse decisions. Hook errors fail open, including audit I/O.
use crate::rule_engine::{
    AUDIT, AUDIT_MAX, AUDIT_OLD, Action, Decision, Entry, INPUT_MAX, compile, operation,
    read_bounded, rule_event,
};
use engine::agent::Agent;
use engine::scope::{Mode, Scope};
use engine::test_signal::Tool;
use predicate::{Condition, MatchResult, Matcher};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::Read;
use std::path::Path;

/// How many rules a notice names.
const NAMED_MAX: usize = 3;

pub enum Outcome {
    Allow,
    Warn(String),
    Block(String),
}

#[derive(Serialize)]
struct Record {
    schema_version: u32,
    mode: Mode,
    action: Action,
    pii_detected: bool,
    error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    nix_test: Option<Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    python3: Option<Decision>,
}

#[derive(Default)]
struct Evaluation {
    python3: Option<Decision>,
    nix_test: Option<Decision>,
    action: Action,
    reason: String,
    pii_detected: bool,
    /// Not every rule could be checked.
    error: bool,
    notice: Option<Notice>,
}

/// Rules that can't be read never stop a call, so the user has to hear of them.
struct Notice {
    session: String,
    text: String,
}

// stdin is one bounded JSON document, terminated by the agent closing its pipe.
// No input-supplied cwd, path or identity selects a policy or an audit target.
pub fn agy(scope: &Scope, home: Option<&Path>, mode: Mode, input: &mut impl Read) -> Value {
    agy_for_agent(scope, home, mode, None, input)
}

pub fn agy_for_agent(
    scope: &Scope,
    home: Option<&Path>,
    mode: Mode,
    agent: Option<Agent>,
    input: &mut impl Read,
) -> Value {
    let Some(payload) = read_bounded(input)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return json!({});
    };
    let name = payload["hookEventName"].as_str().unwrap_or_default();
    if !matches!(name, "PreToolUse" | "PostToolUse" | "PostToolUseFailure") {
        return json!({});
    }
    let call = &payload["toolCall"];
    let mut event = json!({
        "hook_event_name":name,"tool_name":call["name"],"tool_input":call["args"],
        "session_id":payload["conversationId"],"tool_response":payload["result"],
        "tool_use_id":call.get("id").or_else(|| payload.get("toolCallId"))
    });
    if let Some(obj) = event.as_object_mut() {
        if let Some(parent_session) = payload
            .get("parentConversationId")
            .or_else(|| payload.get("parentSessionId"))
            // An ID of another type would make the whole event unreadable, and an
            // unreadable event isn't checked.
            .filter(|v| v.is_string())
            .or_else(|| {
                // The same as `conversationId`, except in a subagent.
                payload
                    .get("rootConversationId")
                    .filter(|root| root.is_string() && **root != payload["conversationId"])
            })
        {
            obj.insert("parent_session_id".to_owned(), parent_session.clone());
        }
        if let Some(parent_call) = call
            .get("parentToolCallId")
            .or_else(|| payload.get("parentToolCallId"))
            .filter(|v| v.is_string())
        {
            obj.insert("parent_tool_call_id".to_owned(), parent_call.clone());
        }
        if payload
            .get("isSubagent")
            .or_else(|| payload.get("subagent"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            obj.insert("is_subagent".to_owned(), json!(true));
        }
        if agy_failed(&payload) {
            obj.insert("tool_failed".to_owned(), json!(true));
        }
    }
    match run_for_agent_parsed(scope, home, mode, agent, None, Some(event)) {
        Outcome::Block(reason) => json!({"decision":"deny","reason":reason}),
        Outcome::Warn(reason) => json!({"decision":"ask","reason":reason}),
        Outcome::Allow => json!({}),
    }
}

/// Antigravity runs the same hook after every call and names a failure in `error`.
/// The text of a command's result starts with its exit code. Only the report to the
/// workspace uses this: the controls and rules that count failures stay as they are.
fn agy_failed(payload: &Value) -> bool {
    let named = payload["error"]
        .as_str()
        .is_some_and(|error| !error.trim().is_empty());
    named
        || payload["toolCall"]["name"] == "run_command"
            && payload["result"]
                .as_str()
                .and_then(|text| text.strip_prefix("Command exited with code "))
                .and_then(|text| text.split(['.', '\n']).next()?.trim().parse::<i64>().ok())
                .is_some_and(|code| code != 0)
}

pub fn run(scope: &Scope, home: Option<&Path>, mode: Mode, input: &mut impl Read) -> Outcome {
    run_for_agent(scope, home, mode, None, input)
}

pub fn run_for_agent(
    scope: &Scope,
    home: Option<&Path>,
    mode: Mode,
    agent: Option<Agent>,
    input: &mut impl Read,
) -> Outcome {
    let mut raw_input = match read_bounded(input) {
        Ok(bytes) => bytes,
        Err(_) => return Outcome::Allow,
    };
    // Only a hook that was given nothing to check looks at the environment.
    if raw_input.is_empty()
        && let Some(event) = usage_event_from_environment()
    {
        raw_input = event;
    }
    let raw_json = serde_json::from_slice::<Value>(&raw_input).ok();
    run_for_agent_parsed(scope, home, mode, agent, Some(&raw_input), raw_json)
}

fn run_for_agent_parsed(
    scope: &Scope,
    home: Option<&Path>,
    mode: Mode,
    agent: Option<Agent>,
    raw_input: Option<&[u8]>,
    raw_json: Option<Value>,
) -> Outcome {
    let mut notice = None;
    let outcome = run_checked(scope, home, mode, agent, raw_input, raw_json, &mut notice)
        .unwrap_or(Outcome::Allow);
    let (Mode::Enforce, Some(home), Some(notice)) = (mode, home, notice) else {
        return outcome;
    };
    let before = match outcome {
        // The agent only gets the reason for the block. A later call has the notice.
        Outcome::Block(_) => return outcome,
        Outcome::Warn(reason) => Some(reason),
        Outcome::Allow => None,
    };
    let key = format!("local rules\0{}\0{}", notice.session, notice.text);
    match (before, saas::saas::warn_once(home, &key)) {
        (Some(reason), true) => Outcome::Warn(format!("{reason}\n{}", notice.text)),
        (None, true) => Outcome::Warn(notice.text),
        (Some(reason), false) => Outcome::Warn(reason),
        (None, false) => Outcome::Allow,
    }
}

/// The extension hands over a finished response in a variable, because an agent
/// that exits at once never writes to the pipe. Anyone who starts the agent can
/// set a variable, so it is never taken as a tool call or a tool result.
fn usage_event_from_environment() -> Option<Vec<u8>> {
    let event = std::env::var(saas::saas::live_usage::EVENT_VARIABLE).ok()?;
    let parsed: Value = serde_json::from_str(&event).ok()?;
    (parsed["hook_event_name"] == saas::saas::live_usage::EVENT).then(|| event.into_bytes())
}

fn run_checked(
    scope: &Scope,
    home: Option<&Path>,
    mode: Mode,
    agent: Option<Agent>,
    raw_input: Option<&[u8]>,
    raw_json: Option<Value>,
    notice: &mut Option<Notice>,
) -> Result<Outcome, String> {
    let event_name = raw_json
        .as_ref()
        .and_then(|json| json["hook_event_name"].as_str());
    // A finished response is not a tool call, so no rule applies to it.
    if event_name == Some(saas::saas::live_usage::EVENT)
        && let (Some(home), Some(agent)) = (home, agent)
    {
        if let Some(raw) = raw_input {
            let started = std::time::Instant::now();
            let found = saas::saas::live_usage::report(home, agent, raw).is_some();
            if agent == Agent::Omp {
                saas::saas::plan_limits::after_response(home, started, found);
            }
        }
        return Ok(Outcome::Allow);
    }
    // The end of a task isn't a tool call either.
    if event_name == Some("Stop")
        && let (Some(home), Some(agent), Some(raw_json)) = (home, agent, raw_json.as_ref())
    {
        if let Ok(Some(conn)) = saas::saas::Connection::load(home, agent) {
            saas::saas::guard_controls::after_task(home, &conn, raw_json);
        }
        return Ok(Outcome::Allow);
    }
    // Nor is the end of a session, which only reports plan limits.
    if event_name == Some(crate::hooks::SESSION_END) {
        return Ok(Outcome::Allow);
    }
    if let Some(event_name @ ("PostToolUse" | "PostToolUseFailure")) = event_name {
        if let Some(raw_json) = raw_json.as_ref()
            && let Some(tool_name) = raw_json["tool_name"].as_str()
        {
            let session_id = raw_json["session_id"].as_str();
            let tool_input = raw_json.get("tool_input").unwrap_or(&Value::Null);
            let tool_response = raw_json.get("tool_response").unwrap_or(&Value::Null);
            // As for the other rules, only Codex sends a turn ID.
            let codex = agent.map_or(raw_json["turn_id"].is_string(), |agent| {
                agent == Agent::Codex
            });
            let finished = crate::check_result::Finished::hook(
                event_name == "PostToolUseFailure",
                codex,
                tool_input,
                tool_response,
            );
            crate::session_guard::observe_post(home, session_id, tool_name, tool_input, &finished);
        }
        if let (Some(home), Some(agent)) = (home, agent)
            && let Ok(Some(conn)) = saas::saas::Connection::load(home, agent)
        {
            let owned;
            let bytes = match raw_input {
                Some(raw) => raw,
                None => {
                    owned = raw_json
                        .as_ref()
                        .and_then(|json| serde_json::to_vec(json).ok())
                        .unwrap_or_default();
                    &owned
                }
            };
            if let Ok(event) = serde_json::from_slice::<saas::saas::live::Event<'_>>(bytes) {
                event.report_result(home, agent, &conn);
                if mode == Mode::Enforce {
                    event.count_result(home, &conn);
                }
            }
        }
        return Ok(Outcome::Allow);
    }
    let session_snapshot = raw_json.as_ref().and_then(|parsed| {
        if parsed.get("hook_event_name").and_then(Value::as_str) != Some("PreToolUse") {
            return None;
        }
        let tool_name = parsed.get("tool_name").and_then(Value::as_str)?;
        let tool_input = parsed.get("tool_input")?;
        Some(crate::session_guard::observe_pre(
            home,
            parsed.get("session_id").and_then(Value::as_str),
            tool_name,
            tool_input,
        ))
    });
    let directory = storage(scope, home)?;
    let rules = match open_file(&directory, "rules.json", false) {
        Ok(mut file) => read_bounded(&mut file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(b"{\"rules\":[]}".to_vec())
        }
        Err(_) => Err("cannot open the file".into()),
    };
    let mut evaluation = evaluate(
        raw_json.as_ref(),
        rules,
        scope,
        mode,
        home,
        agent,
        session_snapshot,
    )
    .unwrap_or_else(|_| Evaluation {
        error: true,
        ..Evaluation::default()
    });
    *notice = evaluation.notice.take();
    // Parse live::Event lazily only on connected Enforce PreToolUse calls.
    let owned_raw;
    let connected = if mode == Mode::Enforce
        && event_name == Some("PreToolUse")
        && let (Some(home), Some(agent)) = (home, agent)
    {
        let bytes = match raw_input {
            Some(raw) => raw,
            None => {
                owned_raw = raw_json
                    .as_ref()
                    .and_then(|json| serde_json::to_vec(json).ok())
                    .unwrap_or_default();
                &owned_raw
            }
        };
        serde_json::from_slice::<saas::saas::live::Event<'_>>(bytes)
            .ok()
            .map(|event| (home, agent, event))
    } else {
        None
    };
    // The workspace's controls count every call of a connected hook, also one
    // that a local rule stops.
    let mut connection = None;
    let mut stopped = None;
    if let Some((home, agent, event)) = &connected {
        connection = saas::saas::Connection::load(home, *agent).ok().flatten();
        stopped = connection
            .as_ref()
            .and_then(|conn| event.check_controls(home, conn));
    }
    let recorded = record(
        &directory,
        &Record {
            schema_version: 1,
            mode,
            action: evaluation.action,
            pii_detected: evaluation.pii_detected,
            error: evaluation.error,
            nix_test: evaluation.nix_test,
            python3: evaluation.python3,
        },
    );
    // A stopped call stays stopped if the audit file is busy.
    if let Some(reason) = stopped
        && !(mode == Mode::Enforce && evaluation.action == Action::Block)
    {
        return Ok(Outcome::Block(reason));
    }
    recorded?;
    let local_outcome = match (mode, evaluation.action) {
        (Mode::Observe, _) | (_, Action::Allow | Action::Log) => Outcome::Allow,
        (Mode::Enforce, Action::Warn) => Outcome::Warn(evaluation.reason),
        (Mode::Enforce, Action::Block) => {
            if let Some(home) = home {
                crate::activity::rule_block(home);
            }
            return Ok(Outcome::Block(evaluation.reason));
        }
    };
    let Some((home, agent, event)) = connected else {
        return Ok(local_outcome);
    };
    let mut combined = local_outcome;
    let mut remote = true;
    if let Ok(Some(bundle)) = saas::saas::PolicyBundle::load_for(home, agent, connection.as_ref()) {
        let mut parsed = raw_json.unwrap_or_else(|| json!({}));
        if let Some(snapshot) = session_snapshot
            && let Some(obj) = parsed.as_object_mut()
        {
            obj.insert("session".into(), snapshot.to_json());
        }
        let (action, reason, escalate) = evaluate_policy_bundle(&bundle, &parsed);
        remote = escalate;
        match action {
            saas::saas::PolicyAction::Block => {
                crate::activity::rule_block(home);
                combined = Outcome::Block(reason);
                remote = false;
            }
            saas::saas::PolicyAction::Warn | saas::saas::PolicyAction::Ask => {
                if matches!(combined, Outcome::Allow) {
                    combined = Outcome::Warn(reason);
                }
            }
            _ => {}
        }
    }
    let Some(conn) = connection else {
        return Ok(combined);
    };
    let Some(mut check) = event.check(&conn) else {
        return Ok(combined);
    };
    if !remote {
        let decision = match combined {
            Outcome::Block(_) => "BLOCK",
            Outcome::Warn(_) => "WARN",
            Outcome::Allow => "ALLOW",
        };
        event.name_for_history(&mut check, home, agent, &conn);
        check.report(&conn, decision, "cached-policy", "local");
        return Ok(combined);
    }
    let resp = check.decide(&conn);
    if resp.rule == "account-inactive" {
        return Ok(combined);
    }
    let decision = resp.parsed_decision();
    let label = match decision {
        saas::saas::Decision::Block | saas::saas::Decision::Ask => "BLOCK",
        saas::saas::Decision::Warn => "WARN",
        saas::saas::Decision::Allow => "ALLOW",
    };
    let outcome = if resp.outcome.is_empty() {
        "unavailable"
    } else {
        &resp.outcome
    };
    event.name_for_history(&mut check, home, agent, &conn);
    check.report(&conn, label, &resp.rule, outcome);
    let reason = if resp.message.is_empty() {
        "Gentrail policy requires review of this tool call".to_owned()
    } else {
        resp.message
    };
    Ok(match decision {
        saas::saas::Decision::Block => {
            crate::activity::rule_block(home);
            Outcome::Block(reason)
        }
        // A hook cannot complete an interactive approval by displaying a warning.
        saas::saas::Decision::Ask => {
            crate::activity::rule_block(home);
            Outcome::Block("Gentrail requires approval before running this tool.".into())
        }
        saas::saas::Decision::Warn => Outcome::Warn(reason),
        saas::saas::Decision::Allow => {
            if resp.rule == "unreachable-allow"
                && saas::saas::should_warn_unreachable_once(home, &check.session)
            {
                Outcome::Warn(reason)
            } else {
                combined
            }
        }
    })
}

fn evaluate_policy_bundle(
    bundle: &saas::saas::PolicyBundle,
    event: &Value,
) -> (saas::saas::PolicyAction, String, bool) {
    let mut best_action = saas::saas::PolicyAction::Allow;
    let mut best_reason = String::new();
    let mut escalate = !bundle.is_current();
    let mut enabled = false;
    for rule in &bundle.rules {
        if !rule.enabled {
            continue;
        }
        enabled = true;
        let matcher = match &rule.condition {
            Value::String(expr) => Matcher::from_expression(expr).ok(),
            other => serde_json::from_value::<Condition>(other.clone())
                .ok()
                .and_then(|c| Matcher::new(&c).ok()),
        };
        match matcher.and_then(|matcher| matcher.evaluate(event).ok()) {
            Some(MatchResult::NotMatched) => continue,
            Some(MatchResult::Matched) => {}
            Some(MatchResult::EvaluationError) | None => {
                escalate = true;
                continue;
            }
        }
        match (rule.execution, rule.action) {
            (saas::saas::PolicyExecution::EscalateRemote, _)
            | (_, saas::saas::PolicyAction::Ask) => {
                escalate = true;
            }
            (saas::saas::PolicyExecution::Local, _) => {
                if rule.action > best_action {
                    best_action = rule.action;
                    best_reason = if rule.message.is_empty() {
                        rule.name.clone()
                    } else {
                        rule.message.clone()
                    };
                }
            }
        }
    }
    (best_action, best_reason, escalate || !enabled)
}

fn check_presidio(home: &Path, text: &str) -> Result<bool, String> {
    let settings = engine::presidio::Settings::read(home)?;
    if !settings.hooks {
        return Ok(false);
    }
    let client = engine::presidio::Client::with_timeout(
        &settings.origin,
        std::time::Duration::from_millis(250),
    )?;
    Ok(!client.detect(text)?.is_empty())
}

fn evaluate(
    input: Option<&Value>,
    rules: Result<Vec<u8>, String>,
    scope: &Scope,
    mode: Mode,
    home: Option<&Path>,
    agent: Option<Agent>,
    session: Option<crate::session_guard::SessionSnapshot>,
) -> Result<Evaluation, String> {
    let input = input.ok_or("invalid hook input")?;
    let hook_event_name = input
        .get("hook_event_name")
        .and_then(Value::as_str)
        .ok_or("invalid hook input")?;
    let tool_name = input
        .get("tool_name")
        .and_then(Value::as_str)
        .ok_or("invalid hook input")?;
    let tool_input = input.get("tool_input").ok_or("invalid hook input")?;
    if hook_event_name != "PreToolUse"
        || tool_name.is_empty()
        || tool_name.len() > 256
        || !tool_input.is_object()
    {
        return Err("unsupported hook event".into());
    }
    let text = serde_json::to_string(tool_input).map_err(|_| "cannot analyze tool input")?;
    let pii_detected = pii::contains_pii(&text)?
        || match home.map(|root| check_presidio(root, &text)).transpose() {
            Ok(detected) => detected.unwrap_or(false),
            Err(_) => {
                let _ = std::io::Write::write_all(
                    &mut std::io::stderr().lock(),
                    b"gentrail: Presidio unavailable. Hook used built-in PII detection only.\n",
                );
                false
            }
        };
    // A hook without a connection isn't told which agent runs it.
    let has_turn_id = input.get("turn_id").is_some_and(|v| !v.is_null());
    let codex = agent.map_or(has_turn_id, |agent| agent == Agent::Codex);
    let mut event = rule_event(
        codex,
        tool_name,
        tool_input,
        session.unwrap_or_default().to_json(),
    );
    event["pii_detected"] = json!(pii_detected);
    let rules = rules.and_then(|bytes| compile(&bytes));
    let session_id = input.get("session_id").and_then(Value::as_str);
    let notice = notice(&rules, scope).map(|text| Notice {
        session: session_id.unwrap_or_default().to_owned(),
        text,
    });
    let mut result = Evaluation {
        pii_detected,
        error: notice.is_some(),
        notice,
        ..Evaluation::default()
    };
    // A rule that can't be read has no effect. Each rule can only make the
    // decision stricter, so the others decide as they would without it.
    let compiled = rules
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| entry.rule.ok().flatten());
    for (action, reason, matcher, tag) in compiled {
        let matched = match matcher.evaluate(&event) {
            Ok(MatchResult::Matched) => true,
            Ok(MatchResult::NotMatched) => false,
            // The policy allows the whole call if a rule fails while it runs.
            Ok(MatchResult::EvaluationError) | Err(_) => {
                return Ok(Evaluation {
                    pii_detected,
                    error: true,
                    notice: result.notice,
                    ..Evaluation::default()
                });
            }
        };
        let decision = if tag.as_ref().is_some_and(|tag| tag.tool == Tool::PiPython) {
            &mut result.python3
        } else {
            &mut result.nix_test
        };
        // The rule for Claude Code matches Codex calls too, and the record has
        // room for one rule. Record the one for Codex if there is one.
        let codex_rule = tag.as_ref().is_some_and(|tag| tag.tool == Tool::Codex);
        if let Some(tag) = tag
            && tag.tool.hook_name() == tool_name
            && if codex_rule {
                codex
            } else {
                decision.is_none()
            }
        {
            *decision = Some(Decision {
                revision: tag.revision,
                warned: mode == Mode::Enforce
                    && matched
                    && action == Action::Warn
                    && action > result.action,
                attempt: if mode == Mode::Enforce && action == Action::Warn {
                    tag.attempt(session_id, operation(tool_name, tool_input), tool_input)
                } else {
                    None
                },
                matched,
            });
        }
        if matched && action > result.action {
            result.action = action;
            result.reason = reason;
        }
    }
    if result.action == Action::Block {
        for decision in [&mut result.nix_test, &mut result.python3]
            .into_iter()
            .flatten()
        {
            decision.warned = false;
        }
    }
    Ok(result)
}

/// What the user has to know about rules that aren't applied.
fn notice(rules: &Result<Vec<Entry>, String>, scope: &Scope) -> Option<String> {
    let file = format!("the {} rules file", scope.name());
    let list = format!("`gentrail rules list --scope {}`", scope.name());
    let entries = match rules {
        Ok(entries) => entries,
        Err(reason) => {
            return Some(format!(
                "No local rule is applied, because {file} can't be read ({reason}). Run {list}."
            ));
        }
    };
    let unread: Vec<_> = entries
        .iter()
        .filter(|entry| entry.enabled)
        .filter_map(|entry| Some((&entry.label, entry.rule.as_ref().err()?)))
        .collect();
    let mut named: Vec<_> = unread
        .iter()
        .take(NAMED_MAX)
        .map(|(label, reason)| format!("{label} ({reason})"))
        .collect();
    if unread.len() > NAMED_MAX {
        named.push(format!("and {} more", unread.len() - NAMED_MAX));
    }
    (!unread.is_empty()).then(|| {
        format!(
            "Gentrail skips what it can't read in {file}: {}. The other rules still apply. Run {list}.",
            named.join(", ")
        )
    })
}

fn storage(scope: &Scope, home: Option<&Path>) -> Result<cap_std::fs::Dir, String> {
    let root = match scope {
        Scope::User => home.ok_or("missing hook home")?,
        Scope::Repo(root) | Scope::Dir(root) => root,
    };
    if !root.is_absolute() || root.as_os_str().len() > 4096 {
        return Err("invalid hook root".into());
    }
    let root = root
        .canonicalize()
        .map_err(|_| "cannot resolve hook root")?;
    let directory = match scope {
        Scope::User => root.join(".config").join("gentrail"),
        Scope::Repo(_) | Scope::Dir(_) => root.join(".gentrail"),
    };
    engine::hook_files::open_directory(&directory, true)?
        .ok_or_else(|| "cannot open hook directory".into())
}

fn open_file(
    directory: &cap_std::fs::Dir,
    name: &str,
    append: bool,
) -> std::io::Result<cap_std::fs::File> {
    let mut options = engine::hook_files::private_options();
    options.read(!append).append(append).create(append);
    let file = directory.open_with(name, &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || (!append && metadata.len() > INPUT_MAX) {
        return Err(std::io::Error::other("invalid hook file"));
    }
    Ok(file)
}

/// Opens the audit file and locks it. Agents run hooks at the same time, so
/// this waits a moment for the others.
fn lock_audit(directory: &cap_std::fs::Dir) -> Result<(std::fs::File, u64), String> {
    use cap_fs_ext::MetadataExt;
    for attempt in 0..=25 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let file = match open_file(directory, AUDIT, true) {
            Ok(file) => file.into_std(),
            // macOS says so while another hook moves the full file away.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err("cannot open hook audit".into()),
        };
        if file.try_lock().is_err() {
            continue;
        }
        // Metadata from the capability handle carries the link count on Windows too.
        let file = cap_std::fs::File::from_std(file);
        let metadata = file.metadata().map_err(|_| "cannot inspect hook audit")?;
        // Another hook can have moved the full file away before this one locked it.
        let current = open_file(directory, AUDIT, true)
            .and_then(|now| now.metadata())
            .is_ok_and(|now| (now.dev(), now.ino()) == (metadata.dev(), metadata.ino()));
        if !current {
            continue;
        }
        #[cfg(unix)]
        let private = cap_std::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 == 0;
        // Windows files inherit the profile's owner-only ACL rather than mode bits.
        #[cfg(not(unix))]
        let private = true;
        if metadata.nlink() != 1 || !private {
            return Err("hook audit unavailable".into());
        }
        return Ok((file.into_std(), metadata.len()));
    }
    Err("hook audit is busy".into())
}

fn record(directory: &cap_std::fs::Dir, record: &Record) -> Result<(), String> {
    use std::io::Write;
    let mut line = serde_json::to_vec(record).map_err(|_| "cannot encode hook audit")?;
    line.push(b'\n');
    let (mut file, length) = lock_audit(directory)?;
    if length.saturating_add(line.len() as u64) > AUDIT_MAX {
        // Start a new file and keep this one until the next is full. `file`
        // holds the lock until the new one is open.
        if directory.rename(AUDIT, directory, AUDIT_OLD).is_err() {
            // The rules matter more than one more line.
            return Ok(());
        }
        let (new, _) = lock_audit(directory)?;
        file = new;
    }
    file.write_all(&line)
        .map_err(|_| "cannot record hook audit".into())
}
