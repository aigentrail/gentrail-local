//! Reviewers may propose replacement text. Only Gentrail selects targets and applies approved changes.
use super::*;
use gentrail_core::artifact::{self, Preview};
use gentrail_core::workspace_suggestions::Event as Decision;
use gentrail_guard::hooks::{self, Activation};
use gentrail_guard::test_rule::{ExactTest, Policy, Stage, Tool, Trigger};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::Child;

const CHAT_MAX: usize = 64 * 1024;
const FRAME_MAX: u64 = 1024 * 1024;
const TURN_TIMEOUT: Duration = Duration::from_secs(180);

struct Rpc {
    child: Child,
    input: mpsc::SyncSender<String>,
    output: Receiver<Update>,
}

impl Drop for Rpc {
    fn drop(&mut self) {
        fix::stop_review(&mut self.child);
    }
}

enum Update {
    Text(String),
    Settled,
    Complete(String),
    Failed(&'static str),
}

fn read_events(stdout: impl Read, events: mpsc::SyncSender<Update>) {
    let mut reader = BufReader::new(stdout);
    let mut frame = Vec::new();
    let mut failed = false;
    loop {
        frame.clear();
        if reader
            .by_ref()
            .take(FRAME_MAX)
            .read_until(b'\n', &mut frame)
            .is_err()
            || !frame.ends_with(b"\n")
        {
            break;
        }
        let Ok(event) = serde_json::from_slice::<Value>(&frame) else {
            break;
        };
        let update = match event["type"].as_str() {
            Some("message_update") if event["assistantMessageEvent"]["type"] == "text_delta" => {
                let Some(delta) = event["assistantMessageEvent"]["delta"].as_str() else {
                    break;
                };
                Update::Text(delta.to_owned())
            }
            Some("message_end") if event["message"]["role"] == "assistant" => {
                failed = matches!(
                    event["message"]["stopReason"].as_str(),
                    Some("error" | "aborted")
                );
                continue;
            }
            Some("agent_settled") if failed || event["aborted"] == true => {
                Update::Failed("pi could not finish. Check its provider and sign-in.")
            }
            Some("agent_settled") => Update::Settled,
            Some("response")
                if event["success"] == false || event["data"]["disposition"] == "handled" =>
            {
                Update::Failed("pi rejected the request. Check your pi version and settings.")
            }
            Some("extension_ui_request" | "tool_execution_start") => {
                Update::Failed("Unexpected tool request. Stopped pi.")
            }
            _ => continue,
        };
        if events.send(update).is_err() {
            break;
        }
    }
}

#[cfg(test)]
#[hegel::test]
fn only_settlement_completes_a_turn(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let aborted = tc.draw(gs::booleans());
    let outcomes = tc.draw(gs::vecs(gs::booleans()).min_size(1).max_size(8));
    let mut frames = String::new();
    for &failed in &outcomes {
        for event in [
            json!({"type":"message_update","assistantMessageEvent":{"type":"thinking_delta","delta":"private"}}),
            json!({"type":"message_end","message":{"role":"assistant","stopReason":if failed {"error"} else {"stop"}}}),
            json!({"type":"agent_end"}),
        ] {
            frames.push_str(&event.to_string());
            frames.push('\n');
        }
    }
    frames.push_str(&json!({"type":"agent_settled","aborted":aborted}).to_string());
    frames.push('\n');
    let (send, output) = mpsc::sync_channel(32);
    read_events(frames.as_bytes(), send);
    let success = !aborted && outcomes.last() == Some(&false);
    assert!(matches!(
        (success, output.try_recv()),
        (true, Ok(Update::Settled)) | (false, Ok(Update::Failed(_)))
    ));
    assert!(matches!(output.try_recv(), Err(TryRecvError::Disconnected)));
}

impl Rpc {
    fn start(handoff: &fix::Handoff) -> std::io::Result<Self> {
        let child = handoff.discussion_command().spawn()?;
        let (send, output) = mpsc::sync_channel(32);
        let (input, requests) = mpsc::sync_channel::<String>(4);
        let mut rpc = Self {
            child,
            input,
            output,
        };
        let stdout = rpc
            .child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("missing pi output"))?;
        let mut stdin = rpc
            .child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("missing pi input"))?;
        std::thread::Builder::new()
            .name("pi-events".into())
            .spawn(move || read_events(stdout, send))?;
        std::thread::Builder::new()
            .name("pi-input".into())
            .spawn(move || {
                for request in requests {
                    if writeln!(stdin, "{request}").is_err() {
                        break;
                    }
                }
            })?;
        Ok(rpc)
    }
}

fn discussion_reply(stdout: impl Read, agent: fix::Agent) -> std::io::Result<String> {
    let mut reply = String::new();
    if agent == fix::Agent::Agy {
        // Only the final response is chat text. Never display tool events or diagnostics.
        for line in BufReader::new(stdout.take(FRAME_MAX)).lines() {
            let event: Value = serde_json::from_str(&line?)?;
            if event["event"] == "result" && event["result"]["status"] == "SUCCESS" {
                return event["result"]["response"]
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| std::io::Error::other("missing agy reply"));
            }
        }
        return Err(std::io::Error::other("agy discussion failed"));
    }
    stdout
        .take(CHAT_MAX as u64 + 1)
        .read_to_string(&mut reply)?;
    Ok(reply)
}

// Pi keeps an RPC session. Other adapters get a fresh process for
// each turn and only the bounded conversation held by this preview.
enum Conversation {
    Pi(Rpc),
    Print {
        handoff: fix::Handoff,
        history: String,
        pending: Option<PrintTurn>,
    },
}

struct PrintTurn {
    process: fix::ReviewProcess,
    output: Receiver<std::io::Result<String>>,
    reply: Option<String>,
}

impl Conversation {
    fn start(handoff: &fix::Handoff) -> std::io::Result<Self> {
        if handoff.agent() == fix::Agent::Pi {
            return Rpc::start(handoff).map(Self::Pi);
        }
        Ok(Self::Print {
            handoff: handoff.clone(),
            history: String::new(),
            pending: None,
        })
    }

    fn send(&mut self, message: String) -> std::io::Result<()> {
        match self {
            Self::Pi(rpc) => rpc
                .input
                .try_send(json!({"type":"prompt","message":message}).to_string())
                .map_err(|_| std::io::Error::other("pi disconnected")),
            Self::Print {
                handoff,
                history,
                pending,
            } => {
                if pending.is_some() || history.len() + message.len() + 20 > CHAT_MAX {
                    return Err(std::io::Error::other("conversation limit reached"));
                }
                history.push_str("User: ");
                history.push_str(&message);
                history.push_str("\nAssistant: ");
                let (process, stdout) = fix::ReviewProcess::discuss(handoff, history.clone())?;
                let agent = handoff.agent();
                let (send, output) = mpsc::sync_channel(1);
                std::thread::Builder::new()
                    .name("review-reply".into())
                    .spawn(move || {
                        let _ = send.send(discussion_reply(stdout, agent));
                    })?;
                *pending = Some(PrintTurn {
                    process,
                    output,
                    reply: None,
                });
                Ok(())
            }
        }
    }

    fn poll(&mut self) -> Result<Update, TryRecvError> {
        match self {
            Self::Pi(rpc) => rpc.output.try_recv(),
            Self::Print {
                history, pending, ..
            } => {
                let Some(turn) = pending else {
                    return Err(TryRecvError::Empty);
                };
                if turn.reply.is_none() {
                    let Ok(reply) = turn.output.try_recv()? else {
                        return Ok(Update::Failed("Could not read the agent reply."));
                    };
                    if reply.trim().is_empty() || history.len() + reply.len() + 1 > CHAT_MAX {
                        return Ok(Update::Failed("Empty or oversized agent reply."));
                    }
                    turn.reply = Some(reply);
                }
                match turn.process.finished() {
                    None => Err(TryRecvError::Empty),
                    Some(false) => Ok(Update::Failed(
                        "Agent failed. Check its version and credentials.",
                    )),
                    Some(true) => {
                        let reply = turn.reply.take().ok_or(TryRecvError::Disconnected)?;
                        history.push_str(&reply);
                        history.push('\n');
                        *pending = None;
                        Ok(Update::Complete(reply))
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Operation {
    Apply,
    Recommended,
    Undo,
    Rule(Stage),
}

enum Turn {
    Local(Operation),
    Working(Instant),
    Ready,
    Failed,
}

enum Message {
    Reply(String),
    User(String),
    Status(String),
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Focus {
    #[default]
    Approve,
    Chat,
    Skip,
}

enum ResultKind {
    Applied,
    Undone,
    Skipped,
    Unavailable(String),
    Failed(String),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    change: usize,
    body: String,
    trigger: Option<ExactTest>,
}

const REVISION: &str = "GENTRAIL_REVISION ";

// The last line may be split across any number of RPC frames. Hide the protocol
// while streaming, and only consider a complete proposal after settlement.
fn split_reply(text: &str) -> (&str, Option<&str>) {
    let text = text.trim_end_matches('\n');
    let (prose, last) = text.rsplit_once('\n').unwrap_or(("", text));
    if let Some(json) = last.strip_prefix(REVISION) {
        (prose, Some(json))
    } else if REVISION.starts_with(last) {
        (prose, None)
    } else {
        (text, None)
    }
}

#[derive(Default)]
struct Controls {
    choices: [Rect; 3],
    approve: Rect,
    skip: Rect,
    input: Rect,
    diff: Rect,
}

struct RuleReview {
    policy: Policy,
    stage: Stage,
    replay: String,
    activation: hooks::Activation,
    save_only: bool,
    scope: &'static str,
}

impl RuleReview {
    fn activates_other_rules(&self) -> bool {
        matches!(
            self.activation(),
            hooks::Activation::Install(Mode::Enforce) | hooks::Activation::Promote
        ) && self.policy.has_other_active_rules()
    }

    const CHOICES: [(Stage, &'static str); 3] = [
        (Stage::Warn, "Remind agent"),
        (Stage::Block, "Block command"),
        (Stage::Observe, "Track only"),
    ];

    fn activation(&self) -> hooks::Activation {
        use hooks::Activation;
        match (self.stage, self.activation) {
            (Stage::Observe, Activation::Promote) => Activation::Keep,
            (Stage::Observe, Activation::Install(_)) => Activation::Install(Mode::Observe),
            _ => self.activation,
        }
    }

    fn load(
        analysis: &Analysis,
        index: usize,
        configuration: &Configuration,
        stage: Stage,
        creating: Option<Trigger>,
    ) -> Result<Self, String> {
        let item = &analysis.recommendations[index];
        let tool = Tool::for_item(item).ok_or("Unsupported rule")?;
        let mut policy = Policy::load(&configuration.home, &configuration.scope, tool)?;
        if creating.is_some() != policy.current.is_none() {
            return Err("Rule changed. Reopen the item.".into());
        }
        if let Some(trigger) = creating {
            if matches!(trigger, Trigger::Exact(_))
                && (tool == Tool::PiPython || analysis.coverage.has_read_gaps())
            {
                return Err("Cannot verify this narrower rule.".into());
            }
            policy.trigger = trigger;
        }
        if !policy.allowed(stage) {
            return Err("Rule changed. Reopen the item.".into());
        }
        let sample = analysis.diagnostics.replay[tool as usize].for_trigger(policy.trigger);
        if policy.current.is_none() && (!analysis.actionable(item) || !tool.eligible(sample)) {
            return Err("Not enough evidence for a new rule. Rescan before reviewing.".into());
        }
        let replay = sample.evaluate(tool, policy.trigger)?;
        let activation = match stage {
            Stage::Disabled | Stage::Remove => hooks::Activation::Keep,
            _ => hooks::Activation::plan(
                gentrail_guard::test_rule::tool_agent(tool),
                &configuration.scope,
                configuration.hook_home(),
                if stage == Stage::Observe && creating.is_none() {
                    Mode::Observe
                } else {
                    Mode::Enforce
                },
            )?,
        };
        Ok(RuleReview {
            policy,
            stage,
            replay,
            activation,
            save_only: false,
            scope: match configuration.scope {
                Scope::User => "all projects",
                Scope::Dir(_) => "this directory",
                Scope::Repo(_) => "this repository",
            },
        })
    }
}
fn candidate(analysis: &Analysis, index: usize) -> Option<Tool> {
    let item = &analysis.recommendations[index];
    let tool = Tool::for_item(item)?;
    (analysis.actionable(item) && tool.eligible(analysis.diagnostics.replay[tool as usize]))
        .then_some(tool)
}
/// A generated CEL rule for the item under review. Replay runs off the UI
/// thread, and the rule is only written after an explicit Ctrl+L.
enum Guardrail {
    Replaying(
        gentrail_guard::session_guard::LocalRule,
        mpsc::Receiver<Result<gentrail_guard::replay::ReplayResult, String>>,
    ),
    Ready(fix::GuardrailPreview),
    Applied(String),
    Failed(String),
}

struct GuidanceProposal {
    preview: Preview,
    guardrail: Option<Guardrail>,
    alternative_rule: Option<Box<RuleReview>>,
}

enum Proposal {
    Done,
    Rule(Box<RuleReview>),
    Guidance(Box<GuidanceProposal>),
}

pub(super) struct Session {
    allow_rules: bool,
    proposal: Proposal,
    conversation: Option<Conversation>,
    pub(super) reviewer: Option<fix::Agent>,
    turn: Turn,
    transcript: Vec<Message>,
    transcript_bytes: usize,
    retry_reason: Option<String>,
    input: String,
    cursor: usize,
    killed: String,
    blink: Instant,
    indices: Vec<usize>,
    results: Vec<ResultKind>,
    /// Set for a suggestion from the workspace: what the workspace will see.
    /// No other rule is offered with it, because Undo would not remove it.
    note: Option<String>,
    show_markers: bool,
    diff: Pager,
    chat: Pager,
    focus: Focus,
    controls: Controls,
    pub(super) minimized: bool,
}

impl Session {
    fn rule(&self) -> Option<&RuleReview> {
        match &self.proposal {
            Proposal::Rule(rule) => Some(rule),
            Proposal::Done | Proposal::Guidance { .. } => None,
        }
    }

    fn rule_mut(&mut self) -> Option<&mut RuleReview> {
        match &mut self.proposal {
            Proposal::Rule(rule) => Some(rule),
            Proposal::Done | Proposal::Guidance { .. } => None,
        }
    }

    fn preview(&self) -> Option<&Preview> {
        match &self.proposal {
            Proposal::Guidance(guidance) => Some(&guidance.preview),
            Proposal::Done | Proposal::Rule(_) => None,
        }
    }

    fn alternative_rule(&self) -> Option<&RuleReview> {
        match &self.proposal {
            Proposal::Guidance(guidance) => guidance.alternative_rule.as_deref(),
            Proposal::Done | Proposal::Rule(_) => None,
        }
    }

    fn guardrail(&self) -> Option<&Guardrail> {
        match &self.proposal {
            Proposal::Guidance(guidance) => guidance.guardrail.as_ref(),
            Proposal::Done | Proposal::Rule(_) => None,
        }
    }

    fn has_proposal(&self) -> bool {
        !matches!(self.proposal, Proposal::Done)
    }

    pub(super) fn start(
        handoff: &fix::Handoff,
        indices: Vec<usize>,
        analysis: &Analysis,
        configuration: &Configuration,
    ) -> Self {
        let mut session = Self::prepare(indices, Turn::Ready, None, analysis, configuration);
        session.reviewer = Some(handoff.agent());
        if session.preview().is_none() {
            return session;
        }
        match Conversation::start(handoff) {
            Ok(rpc) => {
                session.conversation = Some(rpc);
                let items: Vec<_> = session
                    .indices
                    .iter()
                    .map(|&i| &analysis.recommendations[i])
                    .collect();
                let mut prompt = fix::implementation_items(&items, &configuration.scope);
                prompt.push_str("\nGentrail already shows the changes. Explain the evidence and expected benefit in one short sentence per distinct suggestion. Combine duplicate targets. Do not number your response or repeat the diff, path, instructions or approval steps. Read only relevant project guidance. Do not edit files or run commands. Never claim edits, invent evidence or request secrets. Only propose wording revisions when explicitly asked in a follow-up.");
                session.send(prompt);
            }
            Err(_) => session.fail("Could not start the reviewer."),
        }
        session
    }

    pub(super) fn direct(
        indices: Vec<usize>,
        operation: Operation,
        analysis: &Analysis,
        configuration: &Configuration,
    ) -> Self {
        Self::prepare(
            indices,
            Turn::Local(operation),
            None,
            analysis,
            configuration,
        )
    }

    /// Reviews the only suggestion of `analysis`, which the workspace sent.
    pub(super) fn shared(
        operation: Operation,
        note: String,
        analysis: &Analysis,
        configuration: &Configuration,
    ) -> Self {
        Self::prepare(
            vec![0],
            Turn::Local(operation),
            Some(note),
            analysis,
            configuration,
        )
    }

    /// What to tell the workspace about a finished review, and what to show.
    pub(super) fn shared_result(&self, undo: bool) -> (Option<Decision>, Option<String>) {
        match self.results.first() {
            Some(ResultKind::Applied) => (Some(Decision::Approved), None),
            Some(ResultKind::Failed(error)) => (
                (!undo).then_some(Decision::WriteFailed),
                Some(error.clone()),
            ),
            Some(ResultKind::Unavailable(reason)) => (
                (!undo).then_some(Decision::CheckFailed),
                Some(reason.clone()),
            ),
            _ => (None, None),
        }
    }

    fn rule_chat(&mut self, handoff: &fix::Handoff) {
        if self.preview().is_some()
            || self
                .rule()
                .is_some_and(|rule| !matches!(rule.stage, Stage::Disabled | Stage::Remove))
        {
            match Conversation::start(handoff) {
                Ok(rpc) => {
                    self.conversation = Some(rpc);
                    self.turn = Turn::Ready;
                }
                Err(_) => self.fail("Could not start the reviewer."),
            }
        }
    }

    fn can_message(&self) -> bool {
        matches!(self.turn, Turn::Working(_) | Turn::Ready | Turn::Failed)
            || matches!(
                self.turn,
                Turn::Local(
                    Operation::Apply
                        | Operation::Recommended
                        | Operation::Rule(Stage::Observe | Stage::Warn | Stage::Block)
                )
            )
    }

    fn prepare(
        indices: Vec<usize>,
        turn: Turn,
        note: Option<String>,
        analysis: &Analysis,
        configuration: &Configuration,
    ) -> Self {
        let mut session = Self {
            allow_rules: matches!(turn, Turn::Local(Operation::Recommended)),
            proposal: Proposal::Done,
            conversation: None,
            reviewer: None,
            turn,
            transcript: Vec::new(),
            transcript_bytes: 0,
            retry_reason: None,
            input: String::new(),
            cursor: 0,
            killed: String::new(),
            blink: Instant::now(),
            indices,
            results: Vec::new(),
            note,
            show_markers: false,
            diff: Pager::default(),
            chat: Pager::default(),
            focus: Focus::Approve,
            controls: Controls::default(),
            minimized: false,
        };
        session.review_next(analysis, configuration);
        session
    }

    fn next(&self) -> usize {
        self.results.len()
    }

    fn fail(&mut self, message: &'static str) {
        self.conversation = None;
        if matches!(self.transcript.last(), Some(Message::Reply(_))) {
            self.transcript.pop();
        }
        if let Some(reason) = self.retry_reason.take() {
            self.append_status(format!("{reason} Kept the original proposal."));
        }
        self.append_status(format!("{message} Review locally or skip."));
        self.turn = Turn::Failed;
        self.focus = Focus::Chat;
    }

    fn send(&mut self, message: String) {
        if self
            .conversation
            .as_mut()
            .is_some_and(|rpc| rpc.send(message).is_ok())
        {
            self.turn = Turn::Working(Instant::now());
            self.transcript.push(Message::Reply(String::new()));
            self.chat.offset = u16::MAX;
        } else {
            self.fail("Could not send the message. Check the reviewer and conversation size.");
        }
    }

    fn follow_up(&mut self, analysis: &Analysis) {
        if self.transcript_bytes + self.input.len() > CHAT_MAX {
            self.fail("Conversation limit reached.");
            return;
        }
        self.cursor = 0;
        let message = std::mem::take(&mut self.input);
        self.transcript_bytes += message.len();
        let number = self.next() + 1;
        let context = self
            .rule()
            .map(|rule| {
                format!(
                    "This rule matches {}. \
                It cannot see the active environment. Current reminder: {}. \
                Revisions must be a single line under 512 bytes. Do not supply policy code or \
                change enforcement. ",
                    rule.policy.description(),
                    rule.policy.message
                )
            })
            .unwrap_or_else(|| {
                let item = &analysis.recommendations[self.indices[self.next()]];
                let body = self
                    .preview()
                    .and_then(|preview| preview.revision.as_deref())
                    .unwrap_or(&item.action);
                format!(
                    "Review this guidance for {}: {}\nEvidence: {} ({} matches across {} sessions). ",
                    item.agent, body, item.reason(), item.count, item.sessions
                )
            });
        let feedback = self.rule_feedback(analysis);
        let prompt = format!(
            r#"Discussion only. Read only relevant project files. Never read secrets or transcripts, run commands or change files. {context}{feedback}The current change is {number}. Answer briefly. Only if asked to propose or revise a change, end with a line in this format. Replace body with the complete new text. Include a trigger only if explicitly allowed above. No policy code, paths, or extra fields:
{REVISION}{{"change":{number},"body":"Replacement guidance"}}
User: {message}"#
        );
        self.transcript.push(Message::User(message));
        self.send(prompt);
    }

    fn rule_feedback(&self, analysis: &Analysis) -> String {
        let item = &analysis.recommendations[self.indices[self.next()]];
        let Some(tool) = Tool::for_item(item) else {
            return String::new();
        };
        if let Some(rule) = self.rule()
            && (rule.policy.current.is_some() || matches!(rule.policy.trigger, Trigger::Exact(_)))
        {
            return format!(
                "Local backtest of the current rule: {}. Only revise the reminder. ",
                rule.replay
            );
        }
        let all = analysis.diagnostics.replay[tool as usize];
        let Ok(broad) = all.evaluate(tool, Trigger::Direct) else {
            return String::new();
        };
        let mut feedback = format!(
            "Local backtest for {}: {broad}. Failures do not prove the cause. ",
            tool.description()
        );
        if tool == Tool::PiPython {
            feedback.push_str(&format!(
                "{} explicitly reported python3 missing. ",
                all.missing
            ));
            return feedback;
        }
        if !self.allow_rules || analysis.coverage.has_read_gaps() {
            return feedback;
        }
        for test in ExactTest::ALL {
            let trigger = Trigger::Exact(test);
            let narrow = all.for_trigger(trigger);
            if narrow.matches == 0 {
                continue;
            }
            if let Ok(results) = narrow.evaluate(tool, trigger) {
                feedback.push_str(&format!(
                    "Backtest for exactly {} without arguments: {results}. ",
                    test.command()
                ));
                let recoveries = all.exact[test as usize].recoveries;
                feedback.push_str(&format!(
                    "{recoveries} matching recoveries in Nix after repeated failures. "
                ));
                if narrow.matches == all.matches {
                    feedback.push_str(
                        "This matches exactly the same calls. Do not propose this trigger. ",
                    );
                } else if tool.eligible(narrow) && recoveries > 0 {
                    let choice = json!({"trigger": test});
                    feedback.push_str(&format!("Allowed refinement: {choice}. "));
                }
            }
        }
        feedback.push_str("If asked to refine a rule, add only an allowed trigger to the revision object, with a one-line reminder under 512 bytes. Prefer the most relevant clean candidate. If none qualify, explain why using the counts. You may improve the reminder without a trigger, but distinguish wording changes from changes to which commands match. Never propose enforcement. ");
        feedback
    }

    fn append_status(&mut self, text: String) {
        self.transcript.push(Message::Status(text));
        self.chat.offset = u16::MAX;
    }

    // Template rules (Tool) have their own replay-backed review.
    fn start_guardrail(
        item: &gentrail_core::analysis::Recommendation,
        home: &std::path::Path,
    ) -> Option<Guardrail> {
        let rule = fix::guardrail_candidate(item).filter(|_| Tool::for_item(item).is_none())?;
        let (sender, receiver) = mpsc::sync_channel(1);
        let expression = rule.expression.clone();
        let home = home.to_owned();
        let spawned = std::thread::Builder::new()
            .name("gentrail-replay".into())
            .spawn(move || {
                let _ = sender.send(gentrail_guard::replay::replay_cel(&home, &expression));
            });
        spawned.ok().map(|_| Guardrail::Replaying(rule, receiver))
    }

    fn poll_guardrail(&mut self) {
        let Proposal::Guidance(guidance) = &mut self.proposal else {
            return;
        };
        let guardrail = &mut guidance.guardrail;
        let Some(Guardrail::Replaying(_, receiver)) = guardrail else {
            return;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("replay stopped".into()),
        };
        let Some(Guardrail::Replaying(rule, _)) = guardrail.take() else {
            return;
        };
        *guardrail = Some(match result {
            Ok(replay) => Guardrail::Ready(fix::GuardrailPreview { rule, replay }),
            Err(error) => Guardrail::Failed(format!("Guardrail replay unavailable: {error}.")),
        });
    }

    fn apply_guardrail(&mut self, configuration: &Configuration) {
        let Proposal::Guidance(guidance) = &mut self.proposal else {
            return;
        };
        let guardrail = &mut guidance.guardrail;
        let Some(Guardrail::Ready(preview)) = guardrail.take() else {
            return;
        };
        *guardrail = Some(
            match gentrail_guard::session_guard::install_rule(
                &configuration.home,
                &configuration.scope,
                &preview.rule,
            ) {
                Ok(gentrail_guard::session_guard::RuleInstall::Installed { path, total_rules }) => {
                    Guardrail::Applied(format!(
                        "Added {} to {} as a reminder. {total_rules} {} in total.",
                        preview.rule.name,
                        path.display(),
                        if total_rules == 1 { "rule" } else { "rules" }
                    ))
                }
                Ok(gentrail_guard::session_guard::RuleInstall::Present { name, .. }) => {
                    Guardrail::Applied(format!(
                        "Already covered by {name}. rules.json is unchanged."
                    ))
                }
                Err(error) => Guardrail::Failed(format!("Rule not added: {error}")),
            },
        );
    }

    pub(super) fn guardrail_ready(&self) -> bool {
        matches!(self.guardrail(), Some(Guardrail::Ready(_)))
    }

    pub(super) fn guardrail_visible(&self) -> bool {
        matches!(
            self.guardrail(),
            Some(Guardrail::Ready(_) | Guardrail::Applied(_) | Guardrail::Failed(_))
        )
    }

    fn backtest_rejection(&self, analysis: &Analysis, test: ExactTest) -> Option<String> {
        let tool = Tool::for_item(&analysis.recommendations[self.indices[self.next()]])?;
        let all = analysis.diagnostics.replay[tool as usize];
        let sample = all.for_trigger(Trigger::Exact(test));
        let command = test.command();
        let count = sample.matches;
        let unknown = count.saturating_sub(sample.failed + sample.passed);
        if self
            .rule()
            .is_some_and(|rule| matches!(rule.policy.trigger, Trigger::Exact(_)))
        {
            return Some("The current rule already matches a single exact command.".into());
        }
        if count == 0 {
            return Some(format!(
                "No direct runs of {command} were found in this scan."
            ));
        }
        if count == all.matches {
            return Some(format!(
                "Limiting the rule to {command} would match the same {count} commands."
            ));
        }
        if !tool.eligible(sample) {
            return Some(format!(
                "Of {count} runs of {command}, {} failed, {} succeeded and {unknown} had no result. A rule needs at least two failures and no successful or unknown results.",
                sample.failed, sample.passed
            ));
        }
        if all.exact[test as usize].recoveries == 0 {
            return Some(format!(
                "No scan showed {command} passing in Nix after repeated failures."
            ));
        }
        None
    }

    fn settle(&mut self, analysis: &Analysis, configuration: &Configuration) {
        self.turn = Turn::Ready;
        let Some(Message::Reply(text)) = self.transcript.last() else {
            return;
        };
        let retry = self.retry_reason.take();
        let (_, Some(json)) = split_reply(text) else {
            if let Some(reason) = retry {
                self.append_status(format!("{reason} Kept the original proposal."));
            }
            return;
        };
        let next = self.next();
        let mut rejection = None;
        let mut wording_only = false;
        let revised = serde_json::from_str::<Revision>(json)
            .ok()
            .filter(|r| {
                r.change == next + 1
                    && matches!(
                        self.transcript.as_slice(),
                        [.., Message::User(_), Message::Reply(_)]
                    )
            })
            .is_some_and(|r| {
                if (r.trigger.is_some() || self.rule().is_some())
                    && (!artifact::valid_revision(&r.body)
                        || r.body.len() > 512
                        || r.body.contains('\n'))
                {
                    return false;
                }
                if let Some(test) = r.trigger {
                    let trigger = Trigger::Exact(test);
                    let index = self.indices[next];
                    if !self.allow_rules {
                        return false;
                    }
                    rejection = self.backtest_rejection(analysis, test);
                    if rejection.is_some() {
                        return false;
                    }
                    let existing_rule = self.rule().or_else(|| self.alternative_rule());
                    let Ok(mut proposal) = RuleReview::load(
                        analysis,
                        index,
                        configuration,
                        existing_rule.map_or(Stage::Warn, |rule| rule.stage),
                        Some(trigger),
                    ) else {
                        return false;
                    };
                    proposal.save_only = existing_rule.is_some_and(|rule| rule.save_only);
                    proposal.policy.message = r.body;
                    self.proposal = Proposal::Rule(Box::new(proposal));
                } else if let Proposal::Rule(rule) = &mut self.proposal {
                    if rule.policy.message == r.body {
                        return false;
                    }
                    wording_only = true;
                    rule.policy.message = r.body;
                } else if let Proposal::Guidance(guidance) = &mut self.proposal
                    && let Ok(new) = guidance
                        .preview
                        .revise(&analysis.recommendations[self.indices[next]], &r.body)
                {
                    guidance.preview = new;
                } else {
                    return false;
                }
                true
            });
        if revised {
            self.reset_review(self.focus);
            if wording_only {
                self.append_status(
                    "Only the message changed. The rule still matches the same commands.".into(),
                );
            }
        } else {
            self.transcript.pop();
            if retry.is_none()
                && self.conversation.is_some()
                && let Some(reason) = rejection.as_ref()
            {
                let feedback = self.rule_feedback(analysis);
                let number = next + 1;
                let prompt = format!(
                    "Local backtest rejected your revision for change {number}: {reason} {feedback}Try once more using the user's original request. Use the same {REVISION}format, change number {number}, and only an allowed trigger. If no improvement is supported, briefly explain why without a revision. Do not use tools or change enforcement."
                );
                self.retry_reason = rejection;
                self.send(prompt);
                return;
            }
            let reason = rejection
                .or(retry)
                .unwrap_or_else(|| "The agent didn't return a valid change.".into());
            self.append_status(format!("{reason} Kept the original proposal."));
        }
    }

    pub(super) fn poll(&mut self, analysis: &Analysis, configuration: &Configuration) {
        self.poll_guardrail();
        if matches!(self.turn, Turn::Working(start) if start.elapsed() > TURN_TIMEOUT) {
            self.fail("Reviewer timed out. Check its connection.");
        }
        for _ in 0..64 {
            let Some(rpc) = &mut self.conversation else {
                break;
            };
            match rpc.poll() {
                Ok(Update::Complete(text)) => {
                    if matches!(self.turn, Turn::Working(_))
                        && let Some(Message::Reply(reply)) = self.transcript.last_mut()
                    {
                        self.transcript_bytes += text.len();
                        *reply = text;
                        self.settle(analysis, configuration);
                    }
                }
                Ok(Update::Text(text)) if matches!(self.turn, Turn::Working(_)) => {
                    self.transcript_bytes += text.len();
                    if self.transcript_bytes > CHAT_MAX {
                        self.fail("Conversation limit reached.");
                        break;
                    }
                    if let Some(Message::Reply(reply)) = self.transcript.last_mut() {
                        reply.push_str(&text);
                    }
                    if self.chat.offset == self.chat.max_offset {
                        self.chat.offset = u16::MAX;
                    }
                }
                Ok(Update::Settled) if matches!(self.turn, Turn::Working(_)) => {
                    self.settle(analysis, configuration)
                }
                Ok(Update::Settled | Update::Text(_)) => {}
                Ok(Update::Failed(message)) => self.fail(message),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.fail("Reviewer disconnected."),
            }
        }
    }

    fn reset_review(&mut self, focus: Focus) {
        self.select(focus);
        self.show_markers = false;
        self.diff = Pager::default();
        self.controls = Controls::default();
    }

    fn load_guidance(
        &self,
        item: &gentrail_core::analysis::Recommendation,
        analysis: &Analysis,
        configuration: &Configuration,
    ) -> Result<(Preview, Option<Guardrail>), String> {
        match artifact::preview(&configuration.home, &configuration.scope, item) {
            Ok(preview) if matches!(self.turn, Turn::Local(Operation::Undo)) => {
                if preview.installed && preview.owned {
                    Ok((preview, None))
                } else {
                    Err("No matching Gentrail change to undo".into())
                }
            }
            Ok(preview) if preview.installed => Err("Already present".to_owned()),
            Ok(preview) if analysis.actionable(item) => {
                let guardrail = self
                    .note
                    .is_none()
                    .then(|| Self::start_guardrail(item, &configuration.home))
                    .flatten();
                Ok((preview, guardrail))
            }
            Ok(_) => Err("No longer open".into()),
            Err(error) => Err(error),
        }
    }

    fn skip_unavailable(&mut self, item: &gentrail_core::analysis::Recommendation, reason: String) {
        self.append_status(format!(
            "{}. {} · skipped: {reason}",
            self.next() + 1,
            item.agent
        ));
        self.results
            .push(ResultKind::Unavailable(format!("{}: {reason}", item.agent)));
    }

    fn review_guidance(
        &mut self,
        alternative_rule: Box<RuleReview>,
        analysis: &Analysis,
        configuration: &Configuration,
    ) {
        self.proposal = Proposal::Done;
        self.input.clear();
        self.killed.clear();
        self.cursor = 0;
        self.reset_review(Focus::Approve);
        let item = &analysis.recommendations[self.indices[self.next()]];
        match self.load_guidance(item, analysis, configuration) {
            Ok((preview, guardrail)) => {
                self.proposal = Proposal::Guidance(Box::new(GuidanceProposal {
                    preview,
                    guardrail,
                    alternative_rule: Some(alternative_rule),
                }));
            }
            Err(reason) => {
                self.skip_unavailable(item, reason);
                self.review_next(analysis, configuration);
            }
        }
    }

    fn review_next(&mut self, analysis: &Analysis, configuration: &Configuration) {
        self.proposal = Proposal::Done;
        self.input.clear();
        self.killed.clear();
        self.cursor = 0;
        self.reset_review(Focus::Approve);
        while let Some(&index) = self.indices.get(self.next()) {
            let item = &analysis.recommendations[index];
            let stage = match self.turn {
                Turn::Local(Operation::Rule(stage)) => Some(stage),
                _ if self.allow_rules && candidate(analysis, index).is_some() => Some(Stage::Warn),
                _ => None,
            };
            if let Some(stage) = stage {
                match RuleReview::load(
                    analysis,
                    index,
                    configuration,
                    stage,
                    self.allow_rules.then_some(Trigger::Direct),
                ) {
                    Ok(rule) => {
                        self.proposal = Proposal::Rule(Box::new(rule));
                        return;
                    }
                    Err(error) => {
                        self.results.push(ResultKind::Failed(error));
                        continue;
                    }
                }
            }
            match self.load_guidance(item, analysis, configuration) {
                Ok((preview, guardrail)) => {
                    self.proposal = Proposal::Guidance(Box::new(GuidanceProposal {
                        preview,
                        guardrail,
                        alternative_rule: None,
                    }));
                    return;
                }
                Err(reason) => self.skip_unavailable(item, reason),
            }
        }
        self.conversation = None;
        self.chat.offset = u16::MAX;
    }

    fn decide(
        &mut self,
        analysis: &mut Analysis,
        panel: &mut recommendations::Panel,
        configuration: &Configuration,
    ) {
        if matches!(self.turn, Turn::Working(_)) || self.focus == Focus::Chat {
            return;
        }
        if self.focus == Focus::Approve
            && (self.diff.height == 0 || self.diff.offset != self.diff.max_offset)
        {
            return;
        }
        let preview = match std::mem::replace(&mut self.proposal, Proposal::Done) {
            Proposal::Done => return,
            Proposal::Rule(rule) => {
                self.decide_rule(*rule, analysis, panel, configuration);
                self.review_next(analysis, configuration);
                return;
            }
            Proposal::Guidance(guidance) => guidance.preview,
        };
        let index = self.indices[self.next()];
        let (outcome, description) = if self.focus == Focus::Skip {
            (ResultKind::Skipped, "Skipped".to_owned())
        } else if matches!(self.turn, Turn::Local(Operation::Undo)) {
            debug_assert!(preview.installed && preview.owned);
            let item = &analysis.recommendations[index];
            match preview.undo().and_then(|()| {
                gentrail_core::impact::untrack(&configuration.home, &configuration.scope, item)
                    .map_err(|_| "File changed. Could not update local tracking.".to_string())
            }) {
                Ok(()) => {
                    analysis.ranking.applied.remove(&item.id);
                    (ResultKind::Undone, "Undone".to_owned())
                }
                Err(error) => (
                    ResultKind::Failed(error.clone()),
                    format!("Undo failed: {error}"),
                ),
            }
        } else if !analysis.actionable(&analysis.recommendations[index]) {
            (ResultKind::Skipped, "No longer open".to_owned())
        } else {
            match preview
                .apply()
                .and_then(|()| panel.applied(index, analysis, configuration))
            {
                Ok(()) => (ResultKind::Applied, "Verified and tracking".to_owned()),
                Err(error) => (
                    ResultKind::Failed(error.clone()),
                    format!("Change failed: {error}"),
                ),
            }
        };
        self.results.push(outcome);
        self.append_status(format!(
            "{}. {description} · {}",
            self.next(),
            preview.target
        ));
        self.review_next(analysis, configuration);
    }

    fn decide_rule(
        &mut self,
        rule: RuleReview,
        analysis: &mut Analysis,
        panel: &mut recommendations::Panel,
        configuration: &Configuration,
    ) {
        if self.focus == Focus::Skip {
            self.results.push(ResultKind::Skipped);
            return;
        }
        let index = self.indices[self.next()];
        let remove = rule.stage == Stage::Remove;
        let agent = gentrail_guard::test_rule::tool_agent(rule.policy.tool);
        let activation = if rule.save_only {
            hooks::Activation::Keep
        } else {
            rule.activation()
        };
        let result = rule.policy.commit(rule.stage, || {
            activation.apply(
                agent,
                &configuration.scope,
                configuration.hook_home(),
                || {
                    if remove {
                        let item = &analysis.recommendations[index];
                        gentrail_core::impact::untrack(
                            &configuration.home,
                            &configuration.scope,
                            item,
                        )?;
                        analysis.ranking.applied.remove(&item.id);
                    } else if !analysis
                        .ranking
                        .applied
                        .contains(&analysis.recommendations[index].id)
                    {
                        panel
                            .track(index, analysis, configuration)
                            .map_err(|_| "Could not start tracking. Rule not saved.")?;
                    }
                    Ok(())
                },
            )
        });
        self.results.push(match result {
            Ok(()) if remove => ResultKind::Undone,
            Ok(()) => ResultKind::Applied,
            Err(error) => ResultKind::Failed(error),
        });
    }

    fn select(&mut self, focus: Focus) {
        self.focus = focus;
        self.blink = Instant::now();
    }

    fn insert(&mut self, c: char) {
        if self.input.len() + c.len_utf8() <= 4096 {
            self.input.insert(self.cursor, c);
            self.cursor += c.len_utf8();
        }
    }

    fn word_start(&self) -> usize {
        let before = self.input[..self.cursor].trim_end();
        before.trim_end_matches(|c: char| !c.is_whitespace()).len()
    }

    fn word_end(&self) -> usize {
        let after = self.input[self.cursor..].trim_start();
        self.input.len() - after.trim_start_matches(|c: char| !c.is_whitespace()).len()
    }

    fn kill(&mut self, range: std::ops::Range<usize>) {
        if !range.is_empty() {
            self.cursor = range.start;
            self.killed = self.input.drain(range).collect();
        }
    }

    fn edit_shortcut(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        use KeyCode::{Backspace, Char, Left, Right};
        if modifiers.contains(KeyModifiers::ALT) {
            match code {
                Char('b') | Left => self.cursor = self.word_start(),
                Char('f') | Right => self.cursor = self.word_end(),
                Char('d') => self.kill(self.cursor..self.word_end()),
                Backspace => self.kill(self.word_start()..self.cursor),
                _ => {}
            }
            return;
        }
        match code {
            Char('a') => self.cursor = 0,
            Char('e') => self.cursor = self.input.len(),
            Char('b') => self.navigate(Left),
            Char('f') => self.navigate(Right),
            Char('h') => self.navigate(Backspace),
            Char('d') => self.navigate(KeyCode::Delete),
            Char('u') => self.kill(0..self.cursor),
            Char('k') => self.kill(self.cursor..self.input.len()),
            Char('w') | Backspace => self.kill(self.word_start()..self.cursor),
            Char('y') if self.input.len() + self.killed.len() <= 4096 => {
                self.input.insert_str(self.cursor, &self.killed);
                self.cursor += self.killed.len();
            }
            Left => self.cursor = self.word_start(),
            Right => self.cursor = self.word_end(),
            _ => {}
        }
    }

    fn choose_rule(&mut self, stage: Stage) {
        if !matches!(self.turn, Turn::Working(_))
            && let Some(rule) = self.rule_mut()
            && rule.policy.current.is_none()
            && rule.stage != stage
        {
            rule.stage = stage;
            rule.save_only = false;
            self.reset_review(Focus::Approve);
        }
    }

    fn navigate(&mut self, code: KeyCode) {
        let chat = self.focus == Focus::Chat;
        let available = self.can_message();
        match code {
            KeyCode::Left | KeyCode::Right if !chat => {
                if let Some(rule) = self.rule()
                    && let Some(index) = RuleReview::CHOICES
                        .iter()
                        .position(|(stage, _)| *stage == rule.stage)
                {
                    let choices = RuleReview::CHOICES;
                    let step = if code == KeyCode::Right {
                        1
                    } else {
                        choices.len() - 1
                    };
                    self.choose_rule(choices[(index + step) % choices.len()].0);
                }
            }
            KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab => {
                let up = matches!(code, KeyCode::Up | KeyCode::BackTab);
                self.select(match (self.focus, up) {
                    (Focus::Approve, true) | (Focus::Chat, false) => Focus::Skip,
                    (Focus::Skip, false) | (Focus::Chat, true) => Focus::Approve,
                    _ if available => Focus::Chat,
                    (Focus::Approve, false) => Focus::Skip,
                    (Focus::Skip, true) => Focus::Approve,
                });
            }
            KeyCode::Char('1') if !chat => self.select(Focus::Approve),
            KeyCode::Char('2') if !chat => {
                self.select(if available { Focus::Chat } else { Focus::Skip })
            }
            KeyCode::Char('3') if !chat && available => self.select(Focus::Skip),
            KeyCode::Char(c) if available && !c.is_control() => {
                self.select(Focus::Chat);
                self.insert(c);
            }
            KeyCode::Left | KeyCode::Backspace if chat => {
                if let Some((index, _)) = self.input[..self.cursor].char_indices().next_back() {
                    self.cursor = index;
                    if code == KeyCode::Backspace {
                        self.input.remove(index);
                    }
                }
            }
            KeyCode::Right if chat => {
                if let Some(c) = self.input[self.cursor..].chars().next() {
                    self.cursor += c.len_utf8();
                }
            }
            KeyCode::Delete if chat && self.cursor < self.input.len() => {
                self.input.remove(self.cursor);
            }
            KeyCode::Home if chat => self.cursor = 0,
            KeyCode::End if chat => self.cursor = self.input.len(),
            KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home | KeyCode::End => {
                if chat {
                    self.chat.key(code);
                } else {
                    self.diff.key(code);
                }
            }
            _ => {}
        }
        debug_assert!(self.input.is_char_boundary(self.cursor));
    }

    pub(super) fn event(
        &mut self,
        event: &Event,
        analysis: &mut Analysis,
        panel: &mut recommendations::Panel,
        configuration: &Configuration,
    ) -> bool {
        if let Event::Resize(..) = event {
            self.controls = Controls::default();
            self.diff.height = 0;
        }
        if let Event::Mouse(mouse) = event {
            let pos = Position::new(mouse.column, mouse.row);
            match mouse.kind {
                MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                    let pager = if self.controls.diff.contains(pos) {
                        &mut self.diff
                    } else {
                        &mut self.chat
                    };
                    pager.key(if mouse.kind == MouseEventKind::ScrollUp {
                        KeyCode::Up
                    } else {
                        KeyCode::Down
                    });
                }
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(index) = self
                        .controls
                        .choices
                        .iter()
                        .position(|rect| rect.contains(pos))
                    {
                        self.choose_rule(RuleReview::CHOICES[index].0);
                    } else if self.controls.input.contains(pos) {
                        self.select(Focus::Chat);
                    } else if self.controls.approve.contains(pos)
                        || self.controls.skip.contains(pos)
                    {
                        self.focus = if self.controls.approve.contains(pos) {
                            Focus::Approve
                        } else {
                            Focus::Skip
                        };
                        self.decide(analysis, panel, configuration);
                    }
                }
                _ => {}
            }
        }
        if let Event::Paste(text) = event
            && self.can_message()
            && self.has_proposal()
        {
            self.select(Focus::Chat);
            for c in text.chars().filter(|c| !c.is_control()) {
                if self.input.len() + c.len_utf8() > 4096 {
                    break;
                }
                self.insert(c);
            }
        }
        let Event::Key(key) = event else { return false };
        if key.kind != KeyEventKind::Press {
            return false;
        }
        self.blink = Instant::now();
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => return true,
            KeyCode::Char('r')
                if ctrl && self.focus == Focus::Chat && self.conversation.is_none() =>
            {
                let installed = fix::native_agents();
                if installed.is_empty() {
                    self.fail("No agent CLI found on PATH.");
                } else {
                    let next = installed
                        .iter()
                        .position(|item| Some(item.agent) == self.reviewer)
                        .map_or(0, |index| (index + 1) % installed.len());
                    self.reviewer = Some(installed[next].agent);
                }
            }
            KeyCode::Char('l') if ctrl && self.guardrail_ready() => {
                self.apply_guardrail(configuration)
            }
            code if self.focus == Focus::Chat
                && key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.edit_shortcut(code, key.modifiers)
            }
            KeyCode::Char('g') if ctrl && !matches!(self.turn, Turn::Working(_)) => {
                match std::mem::replace(&mut self.proposal, Proposal::Done) {
                    Proposal::Rule(rule) if self.allow_rules => {
                        self.review_guidance(rule, analysis, configuration);
                    }
                    Proposal::Guidance(mut guidance) => {
                        if let Some(rule) = guidance.alternative_rule.take() {
                            self.proposal = Proposal::Rule(rule);
                            self.input.clear();
                            self.cursor = 0;
                            self.reset_review(Focus::Approve);
                        } else {
                            self.proposal = Proposal::Guidance(guidance);
                        }
                    }
                    other => self.proposal = other,
                }
            }
            KeyCode::Char('s') if ctrl && !matches!(self.turn, Turn::Working(_)) => {
                if let Some(rule) = self.rule_mut()
                    && rule.activation() == hooks::Activation::Install(Mode::Observe)
                {
                    rule.save_only = !rule.save_only;
                    self.reset_review(Focus::Approve);
                }
            }
            KeyCode::Esc if self.focus == Focus::Chat => self.select(Focus::Approve),
            KeyCode::Esc if matches!(self.turn, Turn::Local(_) | Turn::Failed) => return true,
            KeyCode::Esc if !self.can_message() => return true,
            KeyCode::Esc => self.minimized = true,
            KeyCode::Char('d') if ctrl && self.has_proposal() => {
                self.show_markers = !self.show_markers;
                self.diff = Pager::default();
            }

            KeyCode::Enter if self.focus != Focus::Chat => {
                self.decide(analysis, panel, configuration)
            }
            KeyCode::Enter
                if self.can_message()
                    && !matches!(self.turn, Turn::Working(_))
                    && !self.input.trim().is_empty() =>
            {
                if self.conversation.is_none() {
                    let Some(reviewer) = self.reviewer else {
                        self.fail("Choose a reviewer with Ctrl+R first.");
                        return false;
                    };
                    match fix::select(&fix::native_agents(), Some(reviewer)) {
                        Ok(agent) => self.rule_chat(&fix::Handoff::with_prompt(
                            agent,
                            String::new(),
                            &configuration.scope,
                        )),
                        Err(_) => self.fail("Agent unavailable. Press Ctrl+R to choose another."),
                    }
                    if self.conversation.is_none() {
                        return false;
                    }
                }
                self.follow_up(analysis)
            }
            KeyCode::Tab if key.modifiers.contains(KeyModifiers::SHIFT) => {
                self.navigate(KeyCode::BackTab)
            }
            code if !ctrl => self.navigate(code),
            _ => {}
        }
        false
    }

    pub(super) fn completion(&self) -> Option<(Option<usize>, Option<Notice>)> {
        if self.has_proposal() {
            return None;
        }
        debug_assert_eq!(self.results.len(), self.indices.len());
        let mut tracked = None;
        let mut applied = 0;
        let mut skipped = 0;
        let mut failure = None;
        let mut unavailable = None;
        for (&index, outcome) in self.indices.iter().zip(&self.results) {
            match outcome {
                ResultKind::Applied => {
                    tracked = Some(index);
                    applied += 1;
                }
                ResultKind::Undone => return Some((None, None)),
                ResultKind::Skipped => skipped += 1,
                ResultKind::Unavailable(reason) => {
                    skipped += 1;
                    unavailable = Some(reason);
                }
                ResultKind::Failed(error) => failure = Some(error),
            }
        }
        let failed = self.results.len() - applied - skipped;
        let summary = format!("{applied} tracked · {skipped} skipped");
        let notice = if let Some(error) = failure {
            Some(Notice::Error(format!(
                "{failed} failed · {summary}. {error}"
            )))
        } else {
            unavailable.map(|reason| Notice::Implementation(format!("{summary} · {reason}")))
        };
        Some((tracked, notice))
    }

    pub(super) fn agent_label(&self) -> &'static str {
        self.reviewer.map_or("Reviewer", fix::Agent::label)
    }

    pub(super) fn status(&self) -> &str {
        match self.turn {
            Turn::Working(_) => "Working",
            Turn::Ready => "Ready to review",
            Turn::Failed | Turn::Local(_) => "Local review",
        }
    }
}

#[cfg(all(test, unix))]
// Integration: Exercise reviewer output and exit status across the process boundary.
#[test]
fn print_reviewers_keep_context_and_reject_failed_turns() -> Result<(), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::PermissionsExt;
    let home = gentrail_core::test_home()?;
    let shell = std::env::var("SHELL")?;
    for agent in fix::Agent::ALL
        .into_iter()
        .filter(|agent| *agent != fix::Agent::Pi)
    {
        let executable = home.path().join(agent.name());
        std::fs::write(
            &executable,
            format!(
                r#"#!{shell}
input=$(cat)
case "$input" in
  *fail*) echo 'do not display'; exit 1 ;;
  *first*answer*second*) reply='kept context' ;;
  *first*) reply='answer' ;;
  *) exit 2 ;;
esac
if [[ "$*" == *stream-json* ]]; then
  echo '{{"event":"init"}}'
  printf '{{"event":"result","result":{{"status":"SUCCESS","response":"%s"}}}}\n' "$reply"
else
  echo "$reply"
fi
"#
            ),
        )?;
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
        let installed = fix::select(&fix::detect(Some(home.path().as_os_str())), Some(agent))?;
        let handoff = fix::Handoff::with_prompt(installed, String::new(), &Scope::User);
        let mut chat = Conversation::start(&handoff)?;
        let mut turn = |message: &str| -> Result<Update, Box<dyn std::error::Error>> {
            chat.send(message.into())?;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match chat.poll() {
                    Ok(update) => return Ok(update),
                    Err(TryRecvError::Empty) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        assert!(matches!(turn("first")?, Update::Complete(text) if text.trim() == "answer"));
        assert!(matches!(turn("second")?, Update::Complete(text) if text.trim() == "kept context"));
        assert!(matches!(turn("fail")?, Update::Failed(_)));
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[hegel::test]
#[allow(clippy::unwrap_used)]
fn agent_replies_cannot_approve_or_redirect_a_change(tc: hegel::TestCase) {
    use hegel::generators as gs;
    use ratatui::{Terminal, backend::TestBackend};
    let home = gentrail_core::test_home().unwrap();
    let configuration = Configuration {
        home: home.path().into(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme: Theme::Dark,
        end: None,
    };
    let mut analysis = Analysis::from(super::tests::report());
    analysis.recommendations = vec![gentrail_core::analysis::Recommendation {
        id: "pi-corrections-scope".into(),
        agent: "pi".into(),
        title: "Limit scope".into(),
        action: "Check the target first.".into(),
        count: 3,
        sessions: 2,
        evidence: Vec::new(),
        state: gentrail_core::analysis::State::Open,
    }];
    let mut session = if tc.draw(gs::booleans()) {
        Session::direct(vec![0], Operation::Recommended, &analysis, &configuration)
    } else {
        Session::prepare(vec![0], Turn::Ready, None, &analysis, &configuration)
    };
    assert!(session.can_message() && session.conversation.is_none());
    let target = session.preview().unwrap().target.clone();
    let width = tc.draw(gs::integers::<u16>().min_value(68).max_value(82));
    let height = tc.draw(gs::integers::<u16>().min_value(10).max_value(52));
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    let mut draw = |session: &mut Session| {
        terminal
            .draw(|frame| {
                session.draw(
                    frame,
                    frame.area(),
                    &Palette::DARK,
                    &analysis,
                    &configuration,
                )
            })
            .unwrap();
    };
    draw(&mut session);
    assert!(session.focus == Focus::Approve);
    let actions = session.controls.approve;
    assert!(actions.width > 0 && session.diff.height > 0 && session.controls.input.width > 0);
    session.navigate(if tc.draw(gs::booleans()) {
        KeyCode::Down
    } else {
        KeyCode::Char('2')
    });
    assert!(session.focus == Focus::Chat && session.input.is_empty());
    draw(&mut session);
    assert_eq!(session.controls.approve, actions);
    let input = session.controls.input;
    let skip = session.controls.skip;
    assert_eq!(
        skip.bottom(),
        PageLayout::new(Rect::new(0, 0, width, height), 82).footer.y
    );
    session.navigate(KeyCode::Down);
    draw(&mut session);
    assert_eq!(session.controls.approve, actions);
    assert_eq!(session.controls.input, input);
    assert_eq!(session.controls.skip, skip);
    session.select(Focus::Chat);
    let draft = tc.draw(
        gs::vecs(gs::sampled_from(vec!['1', '2', '3', 'é', '界', ' ']))
            .min_size(1)
            .max_size(24),
    );
    for &c in &draft {
        session.navigate(KeyCode::Char(c));
    }
    let steps = tc.draw(
        gs::integers::<u8>()
            .min_value(0)
            .max_value(draft.len() as u8),
    );
    for _ in 0..steps {
        session.edit_shortcut(KeyCode::Char('b'), KeyModifiers::CONTROL);
    }
    let split = draft.len() - usize::from(steps);
    let left = draft[..split].iter().collect::<String>();
    let right = draft[split..].iter().collect::<String>();
    assert_eq!(session.cursor, left.len());
    let cut = tc.draw(gs::sampled_from(vec!['u', 'k', 'w']));
    session.edit_shortcut(KeyCode::Char(cut), KeyModifiers::CONTROL);
    match cut {
        'u' => assert_eq!(session.input, right),
        'k' => assert_eq!(session.input, left),
        _ => assert_eq!(
            session.input,
            format!(
                "{}{}",
                left.trim_end()
                    .rsplit_once(' ')
                    .map_or("", |(prefix, _)| &left[..prefix.len() + 1]),
                right
            )
        ),
    }
    session.edit_shortcut(KeyCode::Char('y'), KeyModifiers::CONTROL);
    session.navigate(KeyCode::Char('π'));
    session.navigate(KeyCode::Backspace);
    session.navigate(KeyCode::Down);
    assert!(session.focus == Focus::Skip);
    session.navigate(KeyCode::Up);
    assert!(session.focus == Focus::Chat);
    assert_eq!(session.input, draft.iter().collect::<String>());
    assert!(session.conversation.is_none());
    session.navigate(KeyCode::Up);
    assert!(session.focus == Focus::Approve);
    let number = tc.draw(gs::integers::<u8>().min_value(1).max_value(2));
    let extra = tc.draw(gs::booleans());
    let body = tc.draw(gs::sampled_from(vec![
        "For Rust, check the crate first.",
        "<!-- hidden -->",
        "\u{1b}[31m",
        "",
    ]));
    let mut proposal = json!({"change":number,"body":body});
    if extra {
        proposal["path"] = json!("other");
    }
    let reply = format!("Updated.\n{REVISION}{proposal}");
    let split = tc.draw(
        gs::integers::<u16>()
            .min_value(10)
            .max_value(reply.len() as u16),
    );
    assert_eq!(split_reply(&reply[..usize::from(split)]).0, "Updated.");
    session.transcript = vec![Message::User("Revise it".into()), Message::Reply(reply)];
    session.select(Focus::Chat);
    session.settle(&analysis, &configuration);
    let valid = number == 1 && !extra && body.starts_with("For Rust");
    let preview = session.preview().unwrap();
    assert_eq!(preview.revision.as_deref(), valid.then_some(body));
    assert_eq!(preview.target, target);
    assert!(!std::path::Path::new(&target).exists());
    if valid {
        assert!(session.focus == Focus::Chat);
        assert_eq!(session.diff.height, 0);
    }
    draw(&mut session);
    assert!(session.chat.height > 0 && session.diff.height > 0);
    assert_eq!(session.controls.skip, skip);
    assert!(session.controls.diff.bottom() < session.controls.input.y);
    let rows = (
        session.controls.approve,
        session.controls.input,
        session.controls.skip,
    );
    session.select(Focus::Approve);
    draw(&mut session);
    assert_eq!(
        rows,
        (
            session.controls.approve,
            session.controls.input,
            session.controls.skip
        )
    );
    assert!(session.controls.approve.width > 0);
    assert!(session.controls.approve.y >= session.controls.diff.bottom());
    assert_eq!(session.controls.input.y, session.controls.approve.y + 1);
    assert_eq!(session.controls.skip.y, session.controls.input.y + 1);
    session.fail("Agent unavailable.");
    draw(&mut session);
    assert!(session.can_message() && session.conversation.is_none());
    assert!(session.results.is_empty());
    assert!(session.focus == Focus::Chat && session.controls.skip.width > 0);
    assert!(!std::path::Path::new(&target).exists());
}

#[cfg(all(test, unix))]
#[hegel::test]
#[allow(clippy::unwrap_used)]
fn agent_rule_refinements_require_clean_replay_and_fresh_approval(tc: hegel::TestCase) {
    use gentrail_guard::test_rule::{Replay, TestCounts};
    use hegel::generators as gs;
    let home = gentrail_core::test_home().unwrap();
    let configuration = Configuration {
        home: home.path().into(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme: Theme::Dark,
        end: None,
    };
    let mut report = super::tests::report();
    report.coverage = Default::default();
    let recommendations = vec![gentrail_core::analysis::Recommendation {
        id: "pi-recovery-nix-tests".into(),
        agent: "pi".into(),
        title: "Use Nix".into(),
        action: "Check the project environment.".into(),
        count: 3,
        sessions: 2,
        evidence: Vec::new(),
        state: gentrail_core::analysis::State::Open,
    }];
    let failed = u64::from(tc.draw(gs::integers::<u8>()));
    let passed = u64::from(tc.draw(gs::booleans()));
    let unknown = u64::from(tc.draw(gs::booleans()));
    let matches = failed + passed + unknown;
    let test = ExactTest::ALL[tc.draw(gs::integers::<u8>().max_value(3)) as usize];
    let recoveries = u64::from(tc.draw(gs::booleans()));
    report.diagnostics.replay[Tool::Pi as usize] = Replay {
        calls: matches + 1,
        matches: matches + 1,
        failed,
        passed: passed + 1,
        exact: std::array::from_fn(|i| {
            if i == test as usize {
                TestCounts {
                    recoveries,
                    matches,
                    failed,
                    passed,
                }
            } else {
                TestCounts::default()
            }
        }),
        missing: 0,
    };
    let mut analysis = Analysis::from(report);
    analysis.recommendations = recommendations;
    let mut session = Session::direct(vec![0], Operation::Recommended, &analysis, &configuration);
    assert!(session.preview().is_some() && session.rule().is_none());
    let eligible = failed >= 2 && passed == 0 && unknown == 0 && recoveries > 0;
    assert_eq!(
        session
            .rule_feedback(&analysis)
            .contains(&json!({"trigger": test}).to_string()),
        eligible
    );
    let mut revision = json!({"change":1,"body":"Check Nix first.","trigger":test});
    let extra = tc.draw(gs::booleans());
    if extra {
        revision["action"] = json!("BLOCK");
    }
    session.transcript = vec![
        Message::User("Refine this rule".into()),
        Message::Reply(format!("{REVISION}{revision}")),
    ];
    session.select(Focus::Chat);
    session.settle(&analysis, &configuration);
    assert_eq!(session.rule().is_some(), eligible && !extra);
    if let Some(rule) = session.rule() {
        assert_eq!(rule.stage, Stage::Warn);
        assert!(rule.policy.trigger == Trigger::Exact(test));
        assert!(session.focus == Focus::Chat && session.diff.height == 0);
        let height = tc.draw(gs::integers::<u16>().min_value(10).max_value(40));
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(70, height)).unwrap();
        terminal
            .draw(|frame| {
                session.draw(
                    frame,
                    frame.area(),
                    &Palette::DARK,
                    &analysis,
                    &configuration,
                )
            })
            .unwrap();
        let skip = session.controls.skip;
        assert!(session.diff.height > 0 && session.chat.height > 0);
        session.select(Focus::Approve);
        for (key, stage, mode) in [
            (KeyCode::Right, Stage::Block, Mode::Enforce),
            (KeyCode::Right, Stage::Observe, Mode::Observe),
            (KeyCode::Right, Stage::Warn, Mode::Enforce),
        ] {
            session.navigate(key);
            let rule = session.rule().unwrap();
            assert_eq!(rule.stage, stage);
            assert!(rule.activation() == hooks::Activation::Install(mode));
            terminal
                .draw(|frame| {
                    session.draw(
                        frame,
                        frame.area(),
                        &Palette::DARK,
                        &analysis,
                        &configuration,
                    )
                })
                .unwrap();
            assert_eq!(session.controls.skip, skip);
            assert!(session.diff.height > 0);
            assert!(
                session
                    .controls
                    .choices
                    .iter()
                    .all(|choice| choice.bottom() <= session.controls.diff.y)
            );
        }
    }
    assert!(session.results.is_empty());
    assert!(!home.path().join(".config/gentrail/rules.json").exists());
    assert!(!home.path().join(".pi/agent/AGENTS.md").exists());
}

mod view;
