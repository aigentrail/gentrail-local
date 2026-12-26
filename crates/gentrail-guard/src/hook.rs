//! PreToolUse decisions. Hook errors fail open, including audit I/O.
use gentrail_cel::{Condition, MatchResult, Matcher};
use gentrail_core::scope::{Mode, Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::io::Read;
use std::path::Path;

const INPUT_MAX: u64 = 1 << 20;
const RULES_MAX: usize = 64;
pub(crate) const AUDIT_MAX: u64 = 8 << 20;
pub(crate) const AUDIT: &str = "hook-events.jsonl";
/// The full audit file before the current one.
pub(crate) const AUDIT_OLD: &str = "hook-events.old.jsonl";
/// How many rules a notice names.
const NAMED_MAX: usize = 3;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Action {
    #[default]
    Allow,
    Log,
    Warn,
    Block,
}

pub enum Outcome {
    Allow,
    Warn(String),
    Block(String),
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

#[derive(Deserialize)]
struct Input {
    session_id: Option<Value>,
    /// Only Codex sends one.
    turn_id: Option<Value>,
    hook_event_name: String,
    tool_name: String,
    tool_input: Value,
}

#[derive(Serialize)]
struct Record {
    schema_version: u32,
    mode: Mode,
    action: Action,
    pii_detected: bool,
    error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    nix_test: Option<crate::test_rule::Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    python3: Option<crate::test_rule::Decision>,
}

#[derive(Default)]
struct Evaluation {
    python3: Option<crate::test_rule::Decision>,
    nix_test: Option<crate::test_rule::Decision>,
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
    agent: Option<crate::fix::Agent>,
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
            .filter(|v| !v.is_null())
        {
            obj.insert("parent_session_id".to_owned(), parent_session.clone());
        }
        if let Some(parent_call) = call
            .get("parentToolCallId")
            .or_else(|| payload.get("parentToolCallId"))
            .filter(|v| !v.is_null())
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
    }
    match run_for_agent(scope, home, mode, agent, &mut event.to_string().as_bytes()) {
        Outcome::Block(reason) => json!({"decision":"deny","reason":reason}),
        Outcome::Warn(reason) => json!({"decision":"ask","reason":reason}),
        Outcome::Allow => json!({}),
    }
}

pub fn run(scope: &Scope, home: Option<&Path>, mode: Mode, input: &mut impl Read) -> Outcome {
    run_for_agent(scope, home, mode, None, input)
}

pub fn run_for_agent(
    scope: &Scope,
    home: Option<&Path>,
    mode: Mode,
    agent: Option<crate::fix::Agent>,
    input: &mut impl Read,
) -> Outcome {
    let mut notice = None;
    let outcome =
        run_checked(scope, home, mode, agent, input, &mut notice).unwrap_or(Outcome::Allow);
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
    match (before, gentrail_saas::saas::warn_once(home, &key)) {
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
    let event = std::env::var(gentrail_saas::saas::live_usage::EVENT_VARIABLE).ok()?;
    let parsed: Value = serde_json::from_str(&event).ok()?;
    (parsed["hook_event_name"] == gentrail_saas::saas::live_usage::EVENT)
        .then(|| event.into_bytes())
}

fn run_checked(
    scope: &Scope,
    home: Option<&Path>,
    mode: Mode,
    agent: Option<crate::fix::Agent>,
    input: &mut impl Read,
    notice: &mut Option<Notice>,
) -> Result<Outcome, String> {
    let mut raw_input = read_bounded(input)?;
    // Only a hook that was given nothing to check looks at the environment.
    if raw_input.is_empty()
        && let Some(event) = usage_event_from_environment()
    {
        raw_input = event;
    }
    let raw_json = serde_json::from_slice::<Value>(&raw_input).unwrap_or_default();
    let event_name = raw_json["hook_event_name"].as_str();
    // A finished response is not a tool call, so no rule applies to it.
    if event_name == Some(gentrail_saas::saas::live_usage::EVENT)
        && let (Some(home), Some(agent)) = (home, agent)
    {
        let _ = gentrail_saas::saas::live_usage::report(home, agent, &raw_input);
        return Ok(Outcome::Allow);
    }
    // The end of a task isn't a tool call either.
    if event_name == Some("Stop")
        && let (Some(home), Some(agent)) = (home, agent)
    {
        if let Ok(Some(conn)) = gentrail_saas::saas::Connection::load(home, agent) {
            gentrail_saas::saas::guard_controls::after_task(home, &conn, &raw_json);
        }
        return Ok(Outcome::Allow);
    }
    let connected = match (home, agent) {
        (Some(home), Some(agent)) => {
            serde_json::from_slice::<gentrail_saas::saas::live::Event<'_>>(&raw_input)
                .ok()
                .map(|event| (home, agent, event))
        }
        _ => None,
    };
    if let Some(event_name @ ("PostToolUse" | "PostToolUseFailure")) = event_name {
        if let Some(tool_name) = raw_json["tool_name"].as_str() {
            let session_id = raw_json["session_id"].as_str();
            let tool_input = raw_json.get("tool_input").unwrap_or(&Value::Null);
            let tool_response = raw_json.get("tool_response").unwrap_or(&Value::Null);
            // As for the other rules, only Codex sends a turn ID.
            let codex = agent.map_or(raw_json["turn_id"].is_string(), |agent| {
                agent == crate::fix::Agent::Codex
            });
            let finished = crate::check_result::Finished::hook(
                event_name == "PostToolUseFailure",
                codex,
                tool_input,
                tool_response,
            );
            crate::session_guard::observe_post(home, session_id, tool_name, tool_input, &finished);
        }
        if let Some((home, agent, event)) = &connected
            && let Ok(Some(conn)) = gentrail_saas::saas::Connection::load(home, *agent)
        {
            event.report_result(&conn);
            if mode == Mode::Enforce {
                event.count_result(home, &conn);
            }
        }
        return Ok(Outcome::Allow);
    }
    let session_snapshot = serde_json::from_slice::<Input>(&raw_input)
        .ok()
        .filter(|parsed| parsed.hook_event_name == "PreToolUse")
        .map(|parsed| {
            crate::session_guard::observe_pre(
                home,
                parsed.session_id.as_ref().and_then(Value::as_str),
                &parsed.tool_name,
                &parsed.tool_input,
            )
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
        &raw_input,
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
    // The workspace's controls count every call of a connected hook, also one
    // that a local rule stops.
    let mut connection = None;
    let mut stopped = None;
    if mode == Mode::Enforce
        && let Some((home, agent, event)) = &connected
        && event.hook_event_name == "PreToolUse"
    {
        connection = gentrail_saas::saas::Connection::load(home, *agent)
            .ok()
            .flatten();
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
    if mode != Mode::Enforce || event.hook_event_name != "PreToolUse" {
        return Ok(local_outcome);
    }
    let mut combined = local_outcome;
    let mut remote = true;
    if let Ok(Some(bundle)) =
        gentrail_saas::saas::PolicyBundle::load_for(home, agent, connection.as_ref())
    {
        let mut parsed = serde_json::from_slice::<Value>(&raw_input).unwrap_or_else(|_| json!({}));
        if let Some(snapshot) = session_snapshot
            && let Some(obj) = parsed.as_object_mut()
        {
            obj.insert("session".into(), snapshot.to_json());
        }
        let (action, reason, escalate) = evaluate_policy_bundle(&bundle, &parsed);
        remote = escalate;
        match action {
            gentrail_saas::saas::PolicyAction::Block => {
                crate::activity::rule_block(home);
                combined = Outcome::Block(reason);
                remote = false;
            }
            gentrail_saas::saas::PolicyAction::Warn | gentrail_saas::saas::PolicyAction::Ask => {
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
    let Some(check) = event.check(&conn) else {
        return Ok(combined);
    };
    if !remote {
        let decision = match combined {
            Outcome::Block(_) => "BLOCK",
            Outcome::Warn(_) => "WARN",
            Outcome::Allow => "ALLOW",
        };
        check.report(&conn, decision, "cached-policy", "local");
        return Ok(combined);
    }
    let resp = check.decide(&conn);
    if resp.rule == "account-inactive" {
        return Ok(combined);
    }
    let decision = resp.parsed_decision();
    let label = match decision {
        gentrail_saas::saas::Decision::Block | gentrail_saas::saas::Decision::Ask => "BLOCK",
        gentrail_saas::saas::Decision::Warn => "WARN",
        gentrail_saas::saas::Decision::Allow => "ALLOW",
    };
    let outcome = if resp.outcome.is_empty() {
        "unavailable"
    } else {
        &resp.outcome
    };
    check.report(&conn, label, &resp.rule, outcome);
    let reason = if resp.message.is_empty() {
        "Gentrail policy requires review of this tool call".to_owned()
    } else {
        resp.message
    };
    Ok(match decision {
        gentrail_saas::saas::Decision::Block => {
            crate::activity::rule_block(home);
            Outcome::Block(reason)
        }
        // A hook cannot complete an interactive approval by displaying a warning.
        gentrail_saas::saas::Decision::Ask => {
            crate::activity::rule_block(home);
            Outcome::Block("Gentrail requires approval before running this tool.".into())
        }
        gentrail_saas::saas::Decision::Warn => Outcome::Warn(reason),
        gentrail_saas::saas::Decision::Allow => {
            if resp.rule == "unreachable-allow"
                && gentrail_saas::saas::should_warn_unreachable_once(home, &check.session)
            {
                Outcome::Warn(reason)
            } else {
                combined
            }
        }
    })
}

fn evaluate_policy_bundle(
    bundle: &gentrail_saas::saas::PolicyBundle,
    event: &Value,
) -> (gentrail_saas::saas::PolicyAction, String, bool) {
    let mut best_action = gentrail_saas::saas::PolicyAction::Allow;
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
            (gentrail_saas::saas::PolicyExecution::EscalateRemote, _)
            | (_, gentrail_saas::saas::PolicyAction::Ask) => {
                escalate = true;
            }
            (gentrail_saas::saas::PolicyExecution::Local, _) => {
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

fn check_presidio(home: &Path, text: &str) -> Result<bool, String> {
    let settings = gentrail_core::presidio::Settings::read(home)?;
    if !settings.hooks {
        return Ok(false);
    }
    let client = gentrail_core::presidio::Client::with_timeout(
        &settings.origin,
        std::time::Duration::from_millis(250),
    )?;
    Ok(!client.detect(text)?.is_empty())
}

/// What a rule can read about a tool call, except `pii_detected`. The replay
/// uses this too, so a rule finds in the history what it would find live.
pub(crate) fn rule_event(
    codex: bool,
    tool_name: &str,
    tool_input: &Value,
    session: crate::session_guard::SessionSnapshot,
) -> Value {
    let operation = operation(tool_name, tool_input);
    let exact = crate::test_rule::ExactTest::detect(operation, Some(tool_input));
    let mut event = json!({
        "codex": codex,
        "direct_python3": crate::test_rule::python3(Some(tool_input)),
        "direct_test": crate::test_rule::direct(operation),
        "event_type": "tool_call",
        "hook_event_name": "PreToolUse",
        "session": session.to_json(),
        "tool_input": tool_input,
        "tool_name": tool_name,
    });
    for test in crate::test_rule::ExactTest::ALL {
        event[test.field()] = json!(exact == Some(test));
    }
    event
}

fn operation(tool_name: &str, tool_input: &Value) -> gentrail_core::analysis::Operation {
    let class = crate::fix::ToolClass::from_name(tool_name);
    gentrail_core::analysis::Operation::detect(class, Some(tool_input))
}

fn evaluate(
    input: &[u8],
    rules: Result<Vec<u8>, String>,
    scope: &Scope,
    mode: Mode,
    home: Option<&Path>,
    agent: Option<crate::fix::Agent>,
    session: Option<crate::session_guard::SessionSnapshot>,
) -> Result<Evaluation, String> {
    let input: Input = serde_json::from_slice(input).map_err(|_| "invalid hook input")?;
    if input.hook_event_name != "PreToolUse"
        || input.tool_name.is_empty()
        || input.tool_name.len() > 256
        || !input.tool_input.is_object()
    {
        return Err("unsupported hook event".into());
    }
    let text = serde_json::to_string(&input.tool_input).map_err(|_| "cannot analyze tool input")?;
    let pii_detected = gentrail_pii::contains_pii(&text)?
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
    let codex = agent.map_or(input.turn_id.is_some(), |agent| {
        agent == crate::fix::Agent::Codex
    });
    let mut event = rule_event(
        codex,
        &input.tool_name,
        &input.tool_input,
        session.unwrap_or_default(),
    );
    event["pii_detected"] = json!(pii_detected);
    let rules = rules.and_then(|bytes| compile(&bytes));
    let notice = notice(&rules, scope).map(|text| Notice {
        session: input
            .session_id
            .as_ref()
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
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
        let decision = if tag
            .as_ref()
            .is_some_and(|tag| tag.tool == crate::test_rule::Tool::PiPython)
        {
            &mut result.python3
        } else {
            &mut result.nix_test
        };
        // The rule for Claude Code matches Codex calls too, and the record has
        // room for one rule. Record the one for Codex if there is one.
        let codex_rule = tag
            .as_ref()
            .is_some_and(|tag| tag.tool == crate::test_rule::Tool::Codex);
        if let Some(tag) = tag
            && tag.tool.hook_name() == input.tool_name
            && if codex_rule {
                codex
            } else {
                decision.is_none()
            }
        {
            *decision = Some(crate::test_rule::Decision {
                revision: tag.revision,
                warned: mode == Mode::Enforce
                    && matched
                    && action == Action::Warn
                    && action > result.action,
                attempt: if mode == Mode::Enforce && action == Action::Warn {
                    tag.attempt(
                        input.session_id.as_ref().and_then(Value::as_str),
                        operation(&input.tool_name, &input.tool_input),
                        &input.tool_input,
                    )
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

type Compiled = (Action, String, Matcher, Option<crate::test_rule::Tag>);

/// A rule in the file.
struct Entry {
    /// Its name, or its position if it has no usable one.
    label: String,
    enabled: bool,
    /// `None` for a rule that is switched off.
    rule: Result<Option<Compiled>, String>,
}

fn compile(rules: &[u8]) -> Result<Vec<Entry>, String> {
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
    if let Some(cel) = crate::test_rule::Tool::upgrade(&condition.cel) {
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
    let tag = crate::test_rule::Tag::parse(&rule.name);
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
    gentrail_core::hook_files::open_directory(&directory, true)?
        .ok_or_else(|| "cannot open hook directory".into())
}

fn open_file(
    directory: &cap_std::fs::Dir,
    name: &str,
    append: bool,
) -> std::io::Result<cap_std::fs::File> {
    let mut options = gentrail_core::hook_files::private_options();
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
