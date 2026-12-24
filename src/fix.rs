//! Local agent handoff. Prompts contain only fixed vocabulary and numeric scan aggregates.
#[cfg(test)]
#[path = "fix_tests.rs"]
mod tests;

use crate::report::Report;
use crate::scope::Scope;
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const RESPONSE_STYLE: &str = "Use plain language. Skip greetings, personal identifiers and praise. Merge overlapping findings. Cite exact counts and label uncertainty.";

const REVIEW_INSTRUCTIONS: &str = "Prioritize all distinct concrete issues backed by tool failures, error signatures, and recurring cross-session user prompts.\n\
Fix root causes in code, types, linters, tests, or deterministic hooks (such as gentrail rules) before adding AGENTS.md prose.\n\
Check existing guidance for gaps or conflicts without editing. Ask before reading paths, running commands, installing or using the network. Never read raw transcripts or secrets, upload logs, bypass safeguards or run destructive commands.\n\
Before editing, verify current contents, preserve unrelated work, label new files and show the exact diff. Ask for explicit approval. Launch grants none.\n\
When asked, compare rates over equivalent windows and scopes. Include baseline, denominator, success threshold and rollback criterion. Mark unknowns.\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Codex,
    Pi,
    Omp,
    Agy,
}

impl Agent {
    pub(crate) fn reviewer_label(self) -> &'static str {
        match self {
            Self::Codex => "Codex (OpenAI API)",
            _ => self.label(),
        }
    }

    pub const ALL: [Self; 5] = [Self::Claude, Self::Codex, Self::Pi, Self::Omp, Self::Agy];

    pub(crate) fn step(self, delta: isize) -> Self {
        // Exhaustive match so adding a new Agent variant forces updating `Self::ALL`.
        let index = match self {
            Self::Claude => 0,
            Self::Codex => 1,
            Self::Pi => 2,
            Self::Omp => 3,
            Self::Agy => 4,
        };
        let len = Self::ALL.len() as isize;
        Self::ALL[((index as isize + delta).rem_euclid(len)) as usize]
    }

    pub fn parse(name: &str) -> Result<Self, String> {
        if name == "claude-code" {
            return Ok(Self::Claude);
        }
        Self::ALL
            .into_iter()
            .find(|agent| agent.name() == name)
            .ok_or_else(|| "--agent must be claude, codex, pi, omp, or agy".into())
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Agy => "Antigravity",
            Self::Pi | Self::Omp => self.name(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Omp => "omp",
            Self::Agy => "agy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledAgent {
    pub agent: Agent,
    pub(crate) executable: PathBuf,
}

/// Inspect PATH without probing executables, shells, version commands, or network services.
pub fn detect(path: Option<&OsStr>) -> Vec<InstalledAgent> {
    let Some(path) = path else { return Vec::new() };
    Agent::ALL
        .into_iter()
        .filter_map(|agent| {
            std::env::split_paths(path).find_map(|entry| {
                // A saved reviewer must not resolve to an executable in a new working directory.
                if !entry.is_absolute() {
                    return None;
                }
                let executable = entry.join(agent.name());
                let metadata = executable.metadata().ok()?;
                #[cfg(unix)]
                let executable_file = {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                };
                #[cfg(not(unix))]
                let executable_file = metadata.is_file();
                executable_file.then_some(InstalledAgent { agent, executable })
            })
        })
        .collect()
}

pub fn select(
    agents: &[InstalledAgent],
    requested: Option<Agent>,
) -> Result<InstalledAgent, String> {
    if let Some(requested) = requested {
        return agents
            .iter()
            .find(|installed| installed.agent == requested)
            .cloned()
            .ok_or_else(|| format!("{} is not executable on PATH", requested.name()));
    }
    match agents {
        [agent] => Ok(agent.clone()),
        [] => Err("no supported local agent found on PATH (claude, codex, pi, omp, agy)".into()),
        _ => Err(
            "multiple local agents found. Select one with --agent claude|codex|pi|omp|agy".into(),
        ),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handoff {
    agent: InstalledAgent,
    prompt: String,
    directory: Option<PathBuf>,
}

impl Handoff {
    pub fn agent(&self) -> Agent {
        self.agent.agent
    }

    pub(crate) fn discussion_command(&self) -> Command {
        let mut command = Command::new(&self.agent.executable);
        if let Some(directory) = &self.directory {
            command.current_dir(directory);
        }
        match self.agent() {
            Agent::Pi => command.args([
                "--mode", "rpc", "--no-session", "--no-extensions", "--no-mcp", "--no-approve",
                "--tools", "read,grep,find,ls",
            ]),
            Agent::Claude => command.args([
                "--print", "--no-session-persistence", "--strict-mcp-config", "--settings",
                r#"{"disableAllHooks":true}"#, "--permission-mode", "dontAsk",
                "--tools", "Read,Grep,Glob", "--allowedTools", "Read,Grep,Glob",
            ]),
            Agent::Omp => command.env("PI_AUTO_QA", "0").args([
                "--print", "--no-session", "--no-extensions", "--no-title", "--no-prewalk",
                "--tools", "read,grep,glob",
            ]),
            Agent::Codex => command.args([
                "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
                "-c", "mcp_servers={}", "-c", r#"web_search="disabled""#,
                "--disable", "hooks", "--disable", "plugins", "--disable", "multi_agent",
                "--disable", "shell_tool", "--disable", "unified_exec", "--disable", "apply_patch_freeform",
                "--disable", "apps", "--disable", "image_generation", "-",
            ]),
            Agent::Agy => command.args([
                "--mode", "plan", "--settings",
                r#"{"permissions":{"deny":["write_file(*)","command(*)","unsandboxed(*)","mcp(*)","read_url(*)","execute_url(*)"]}}"#,
                "--input-format", "stream-json", "--output-format", "stream-json",
            ]),
        };
        pipe_agent(&mut command);
        command
    }

    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    pub fn new(agent: InstalledAgent, report: &Report, scope: &Scope) -> Self {
        Self::with_prompt(agent, prompt(report, scope), scope)
    }

    pub fn for_recommendation(
        agent: InstalledAgent,
        item: &crate::analysis::Recommendation,
        scope: &Scope,
    ) -> Self {
        Self::with_prompt(agent, recommendation_prompt(item), scope)
    }

    pub(crate) fn with_prompt(agent: InstalledAgent, prompt: String, scope: &Scope) -> Self {
        Self {
            agent,
            prompt,
            directory: match scope {
                Scope::User => None,
                Scope::Dir(root) | Scope::Repo(root) => Some(root.clone()),
            },
        }
    }
}

/// Only for review children started with process_group(0). Keep the group
/// leader unreaped until after signaling so its PID cannot be reused.
pub(crate) fn stop_review(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal, kill_process_group};
        if kill_process_group(Pid::from_child(child), Signal::KILL).is_err() {
            let _ = child.kill();
        }
    }
    #[cfg(not(unix))]
    let _ = child.kill();
    let _ = child.wait();
}

pub(crate) fn native_agents() -> Vec<InstalledAgent> {
    detect(std::env::var_os("PATH").as_deref())
}

pub(crate) fn reviewers() -> Vec<InstalledAgent> {
    let mut agents = native_agents();
    agents.retain(|installed| match installed.agent {
        Agent::Codex => std::env::var_os("CODEX_API_KEY").is_some_and(|key| !key.is_empty()),
        _ => true,
    });
    agents
}

fn review_command(handoff: &Handoff, workspace: &std::path::Path) -> std::io::Result<Command> {
    let mut command = Command::new(&handoff.agent.executable);
    match handoff.agent() {
        Agent::Pi => {
            command.args([
                "--no-session",
                "--no-tools",
                "--no-extensions",
                "--no-mcp",
                "--no-context-files",
                "--no-skills",
                "--no-prompt-templates",
                "--no-approve",
            ]);
            command.args(["--mode", "json", handoff.prompt()]);
        }
        Agent::Claude => {
            command.args([
                "--safe-mode",
                "--settings",
                r#"{"disableAllHooks":true}"#,
                "--tools",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--no-session-persistence",
                "--print",
                "--output-format",
                "text",
            ]);
        }
        Agent::Omp => {
            command.env("PI_AUTO_QA", "0").args([
                "--no-tools",
                "--no-extensions",
                "--no-rules",
                "--no-skills",
                "--no-context-files",
                "--no-session",
                "--no-title",
                "--no-prewalk",
                "--print",
            ]);
        }
        Agent::Agy => {
            command.args([
                "--disable-slash-commands",
                "--mode",
                "plan",
                "--print",
                "--output-format",
                "text",
            ]);
        }
        Agent::Codex => {
            // Ignoring config alone still loads global AGENTS.md. Keep the real
            // Codex home, login files and workspace out of this invocation.
            command
                .env("CODEX_HOME", workspace)
                .env("HOME", workspace)
                .args([
                    "exec",
                    "--ephemeral",
                    "--ignore-user-config",
                    "--ignore-rules",
                    "--skip-git-repo-check",
                    "--sandbox",
                    "read-only",
                    "-c",
                    "project_doc_max_bytes=0",
                    "-c",
                    "tools.experimental_request_user_input.enabled=false",
                    "-c",
                    "tools.update_plan.enabled=false",
                    "-c",
                    r#"web_search="disabled""#,
                    "--enable",
                    "skip_host_skill_discovery",
                ]);
            for feature in [
                "goals",
                "shell_tool",
                "unified_exec",
                "apply_patch_freeform",
                "view_image",
                "multi_agent",
                "hooks",
                "plugins",
                "memories",
                "image_generation",
                "apps",
                "tool_search",
                "request_permissions_tool",
                "skill_search",
                "shell_snapshot",
            ] {
                command.args(["--disable", feature]);
            }
            command.arg("-");
        }
    }
    command.current_dir(workspace);
    pipe_agent(&mut command);
    Ok(command)
}

fn pipe_agent(command: &mut Command) {
    use std::process::Stdio;
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    command
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
}

pub(crate) struct ReviewProcess {
    child: Option<std::process::Child>,
    _workspace: Option<tempfile::TempDir>,
}

impl Drop for ReviewProcess {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            stop_review(child);
        }
    }
}

impl ReviewProcess {
    pub fn start(handoff: &Handoff) -> std::io::Result<(Self, std::process::ChildStdout)> {
        let workspace = tempfile::tempdir()?;
        let command = review_command(handoff, workspace.path())?;
        let input = (handoff.agent() != Agent::Pi).then(|| handoff.prompt.clone());
        Self::spawn(command, input, Some(workspace))
    }

    pub fn discuss(
        handoff: &Handoff,
        prompt: String,
    ) -> std::io::Result<(Self, std::process::ChildStdout)> {
        let input = if handoff.agent() == Agent::Agy {
            let event = serde_json::json!({"event":"user","message":{"content":prompt}});
            format!("{event}\n")
        } else {
            prompt
        };
        Self::spawn(handoff.discussion_command(), Some(input), None)
    }

    fn spawn(
        mut command: Command,
        input: Option<String>,
        workspace: Option<tempfile::TempDir>,
    ) -> std::io::Result<(Self, std::process::ChildStdout)> {
        let mut child = command.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let process = Self {
            child: Some(child),
            _workspace: workspace,
        };
        if let Some(prompt) = input {
            let mut stdin = stdin.ok_or_else(|| std::io::Error::other("missing reviewer input"))?;
            std::thread::Builder::new()
                .name("review-input".into())
                .spawn(move || stdin.write_all(prompt.as_bytes()))?;
        }
        Ok((
            process,
            stdout.ok_or_else(|| std::io::Error::other("missing reviewer output"))?,
        ))
    }

    pub fn finished(&mut self) -> Option<bool> {
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) => {
                self.child = None;
                Some(status.success())
            }
            Err(_) => Some(false),
        }
    }
}

/// Start an interactive harness with one initial prompt argument. Do not bypass approvals.
/// Agent stdin/stdout/stderr remain attached to the caller's terminal.
pub fn launch(handoff: &Handoff) -> Result<(), String> {
    let mut command = Command::new(&handoff.agent.executable);
    if handoff.agent.agent == Agent::Agy {
        command.arg("--prompt-interactive");
    }
    command.arg(&handoff.prompt);
    if let Some(directory) = &handoff.directory {
        command.current_dir(directory);
    }
    let status = command
        .status()
        .map_err(|_| format!("cannot start {}", handoff.agent.agent.name()))?;
    if !status.success() {
        return Err(format!(
            "{} exited unsuccessfully",
            handoff.agent.agent.name()
        ));
    }
    Ok(())
}

fn distribution(item: &crate::analysis::Recommendation) -> String {
    let Some(maximum) = item.evidence.iter().map(|entry| entry.count).max() else {
        return String::new();
    };
    format!("Most matches in one session: {maximum} of {}.", item.count)
}

/// Preview exactly the aggregates the selected harness will receive. Never include session keys.
pub(crate) fn workflow_prompt(analysis: &crate::analysis::Analysis, scope: &Scope) -> String {
    let mut output = String::from("Workflow review · last 30 days\n");
    output.push_str(r#"Use the evidence below. You may read project files (such as AGENTS.md, CLAUDE.md, or config files) to tailor your suggestions, but do not edit files or run destructive commands.
Return newline-delimited JSON, one complete object per line, no markdown or commentary.
Schema: {"title":"Short imperative title","reason":"Punchy one-line summary.","details":"Fuller explanation with counts and root cause.","evidence_ids":["finding-1"],"proposed_change":"One concrete change.","confidence":"high"}
Use high, medium or low confidence. Title at most 58 characters, reason 90 (punchy for list), details 600 (fuller explanation with counts for side preview), proposed_change 300. No digits in title, reason, or proposed_change; put exact counts and context in details.
Prioritize the user's goals. Merge the same problem across harnesses into one suggestion. Tailor every suggestion dynamically to the user's actual tool failures, failure categories, excessive turns, aborts, repeated prompts, and project files. Cite matching finding IDs when applicable, or use [] for newly synthesized findings. Never invent statistics or causes.
Prefer deterministic fixes in this order: (1) codebase structure, types, or tooling, (2) executable checks like linters, ast-grep rules, tests, or Gentrail CEL hook rules (`gentrail rules install-pack --pack trust`), (3) runtime verification gates, and (4) AGENTS.md or skill prose only when an executable check cannot catch the mistake.
"#);
    if !analysis.ranking.work.is_empty() {
        output.push_str("Work: ");
        output.push_str(
            &analysis
                .ranking
                .work
                .iter()
                .map(|work| work.label())
                .collect::<Vec<_>>()
                .join(", "),
        );
        output.push_str(". Prioritize fixes relevant to this work.\n");
    }
    if let Some(goals) = &analysis.ranking.priorities
        && !goals.is_empty()
    {
        output.push_str("Priorities: ");
        output.push_str(
            &goals
                .iter()
                .map(|goal| goal.label())
                .collect::<Vec<_>>()
                .join(", "),
        );
        output.push_str(".\n");
    }
    let mut items: Vec<_> = analysis
        .recommendations
        .iter()
        .enumerate()
        .filter(|(_, item)| analysis.actionable(item))
        .collect();
    items.sort_by(|(_, a), (_, b)| analysis.ranking.compare(a, b));
    if !items.is_empty() {
        output.push_str("\nRecurring patterns over 30 days:\n");
    }
    for (index, item) in items {
        output.push_str(&format!(
            "finding-{} · {}: {}. {} {} matches in {} sessions. {}\n",
            index + 1,
            item.agent,
            item.suggestion(),
            item.reason(),
            item.count,
            item.sessions,
            distribution(item)
        ));
    }
    let totals = analysis.totals();
    append_evidence_sections(&mut output, &totals, &analysis.report.projects);
    let scored =
        crate::factory::score_analysis(analysis, &crate::factory::FactoryConfig::default());
    if !scored.is_empty() {
        output.push_str("\nScored factory findings (simulated gates):\n");
        for finding in scored {
            output.push_str(&format!(
                "- [{}] {} ({}) -> gate {}\n",
                finding.severity.label(),
                finding.rule_name,
                finding.signal_summary,
                finding.proposed_gate.label()
            ));
        }
    }
    output.push_str("\nCounts do not establish causes. Tracking does not prove improvement.\n");
    output.push_str(&analysis.report.plain_text(scope));
    output
}

fn append_evidence_sections(
    output: &mut String,
    totals: &crate::report::Counts,
    projects: &std::collections::BTreeMap<String, crate::report::ProjectMetrics>,
) {
    if !totals.tool_stats.is_empty() {
        let mut by_tool: Vec<_> = totals.tool_stats.iter().collect();
        by_tool.sort_by(|a, b| {
            b.1.failures
                .cmp(&a.1.failures)
                .then_with(|| b.1.calls.cmp(&a.1.calls))
        });
        output.push_str("\nTool failure breakdown:\n");
        for (tool, stats) in by_tool.into_iter().take(15) {
            let pct = if stats.calls > 0 {
                (stats.failures as f64 / stats.calls as f64) * 100.0
            } else {
                0.0
            };
            output.push_str(&format!(
                "- {tool}: {} failures / {} calls ({pct:.1}%)\n",
                stats.failures, stats.calls
            ));
        }
    }
    let mut sigs: Vec<_> = totals
        .error_signatures
        .iter()
        .filter(|(_, count)| **count >= 2)
        .collect();
    if !sigs.is_empty() {
        sigs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        output.push_str("\nTop normalized error signatures (PII-redacted):\n");
        for ((tool, sig), count) in sigs.into_iter().take(25) {
            output.push_str(&format!("- [{tool}] ({count}x) {sig}\n"));
        }
    }
    let mut recurring: Vec<_> = totals
        .recurring_prompts
        .iter()
        .filter(|(_, sessions)| **sessions >= 2)
        .collect();
    if !recurring.is_empty() {
        recurring.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        output.push_str("\nRecurring user prompts across sessions (PII-redacted):\n");
        for (prompt, sessions) in recurring.into_iter().take(15) {
            output.push_str(&format!("- ({sessions} sessions) {prompt}\n"));
        }
    }
    output.push_str(&format!(
        "\nTurn & behavioral signals:\n- Main user messages: {} ({} internal advisor messages excluded)\n- Turns with errors: {}, Turns with 3+ errors: {}, Turns with 50+ calls: {}\n- Failure streaks: {}, Rapid aborts: {}, Repeated prompts: {}, Post-failure turns: {}, Repeated tool approaches: {}\n",
        totals.tasks,
        totals.internal_advisor_messages,
        totals.turns_with_errors,
        totals.turns_with_three_plus_errors,
        totals.turns_with_fifty_plus_calls,
        totals.frustration.tool_failure_streaks,
        totals.frustration.rapid_aborts,
        totals.frustration.repeated_prompts,
        totals.frustration.correction_turns,
        totals.repeated_tool_approaches,
    ));
    let mut by_project: Vec<_> = projects
        .iter()
        .filter(|(_, m)| m.input_tokens > 0 || m.output_tokens > 0 || m.duration_ms > 0)
        .collect();
    if !by_project.is_empty() {
        by_project.sort_by(|a, b| {
            b.1.estimated_cost_micros
                .cmp(&a.1.estimated_cost_micros)
                .then_with(|| b.1.tool_calls.cmp(&a.1.tool_calls))
        });
        output.push_str("\nProject breakdown (tokens, estimated cost, duration, sub-agents):\n");
        for (name, m) in by_project.into_iter().take(10) {
            let cost_usd = m.estimated_cost_micros as f64 / 1_000_000.0;
            let mins = m.duration_ms as f64 / 60_000.0;
            let total_tokens = m.input_tokens + m.output_tokens + m.cache_read_tokens;
            let models = if m.models.is_empty() {
                "unknown".to_owned()
            } else {
                m.models
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            output.push_str(&format!(
                "- {name}: {} sessions · {} calls ({} failed) · {} tokens (~${cost_usd:.2}) · {mins:.1}m · {} sub-agents · models: {models}\n",
                m.sessions,
                m.tool_calls,
                m.failed_tool_calls,
                total_tokens,
                m.sub_agents,
            ));
        }
    }
}

pub(crate) fn implementation_prompt(
    items: &[&crate::analysis::Recommendation],
    scope: &Scope,
) -> String {
    let mut prompt = implementation_items(items, scope);
    prompt.push_str("\nCheck for existing guidance first. Ask before reading specific files or running commands. Never read transcripts or secrets.\n\
        If a target is generated or linked, locate its authoritative source, including Nix configuration. Do not overwrite managed files.\n\
        Skip changes already covered. Consolidate overlaps, preserve unrelated edits and show one plan with exact paths and diffs.\n\
        Wait for explicit approval before editing. Launch approval is not edit approval.\n\
        Implement only the approved changes. Verify each one and report what changed, what was skipped and how to undo it. Ask before any network access or installation.\n");
    prompt.push_str(RESPONSE_STYLE);
    prompt
}

pub(crate) fn implementation_items(
    items: &[&crate::analysis::Recommendation],
    scope: &Scope,
) -> String {
    debug_assert!(!items.is_empty());
    let mut prompt = format!(
        "Review the {} selected suggestion{} below ({} scope).\n",
        items.len(),
        if items.len() == 1 { "" } else { "s" },
        scope.name()
    );
    for (index, item) in items.iter().enumerate() {
        let kind = if item.skill().is_some() {
            "skill"
        } else {
            "instruction"
        };
        prompt.push_str(&format!(
            "\n{}. {}: {}\n{} {} matches across {} sessions in the last 30 days. {}\n{}Proposed {kind} (not yet approved):\n{}\n",
            index+1,
            item.agent,
            item.suggestion(),
            item.reason(),
            item.count,
            item.sessions,
            distribution(item),
            guardrail_prompt(item),
            item.action,
        ));
    }
    prompt
}

pub fn recommendation_prompt(item: &crate::analysis::Recommendation) -> String {
    format!(
        "Review this workflow for {}: {}.\nObserved: {}\nLast 30 days: {} matches in {} sessions. {}\n{}Candidate {} (not an approved change):\n{}\n\nReview instructions:\n{RESPONSE_STYLE}\n{REVIEW_INSTRUCTIONS}",
        item.agent,
        item.title,
        item.reason(),
        item.count,
        item.sessions,
        distribution(item),
        guardrail_prompt(item),
        if item.skill().is_some() {
            "skill"
        } else {
            "instruction"
        },
        item.action
    )
}

/// Executable checks come before prose. The rule is a candidate, never an approved change.
fn guardrail_prompt(item: &crate::analysis::Recommendation) -> String {
    guardrail_candidate(item).map_or_else(String::new, |rule| {
        format!(
            "Candidate Gentrail rule (not yet approved, prefer it over prose when it catches the failure):\n{} {}: {}\n",
            rule.action.as_str(),
            rule.name,
            rule.expression
        )
    })
}

/// The recurring failure a generated rule targets. Matched by the stable
/// recommendation id suffix, so UI copy can change without changing rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardrailKind {
    IdenticalRetries,
    UnverifiedShip,
    EditChurn,
    DestructiveCommand,
    TestsOutsideNix,
}

impl GuardrailKind {
    const ALL: [(Self, &'static [&'static str]); 5] = [
        (
            Self::IdenticalRetries,
            &[
                "unchanged-retries",
                "recovery-shell-retries",
                "recovery-tests",
                "recovery-build",
            ],
        ),
        (
            Self::UnverifiedShip,
            &[
                "corrections-tests",
                "workflow-edit-test",
                "workflow-format-test",
                "workflow-generate-test",
            ],
        ),
        (Self::EditChurn, &["corrections-scope"]),
        (Self::DestructiveCommand, &["corrections-safety"]),
        (Self::TestsOutsideNix, &["recovery-nix-tests"]),
    ];

    fn for_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find_map(|(kind, suffixes)| {
            suffixes
                .iter()
                .any(|suffix| {
                    id.strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('-'))
                })
                .then_some(kind)
        })
    }

    fn rule(self) -> crate::session_guard::LocalRule {
        // Raw string keeps \t and \n as CEL escapes and avoids nested repetitions for Go/RE2 admission.
        const DESTRUCTIVE: &str = r"(^|[;&| \t\n])(rm[ \t\n]+-[a-zA-Z]*[rf]|git[ \t\n]+(reset[ \t\n]+--hard|clean[ \t\n]+-[a-zA-Z]*f|push[ \t\n]+(-f|--force))|chmod[ \t\n]+777|chmod[ \t\n]+-R[ \t\n]+777|mkfs|dd[ \t\n]+if=)";
        let (name, message, expression) = match self {
            Self::IdenticalRetries => (
                "gentrail:fix-break-identical-retries",
                "This exact tool call already failed twice in a row. Read the first error and change one input before retrying.".to_owned(),
                "e.session.identical_retry_streak >= 2".to_owned(),
            ),
            Self::UnverifiedShip => (
                "gentrail:fix-verify-before-ship",
                "Edits since the last passing check are unverified. Run the focused tests and confirm they pass before committing or pushing.".to_owned(),
                "e.session.is_shipping_command == true && e.session.unverified_edits == true".to_owned(),
            ),
            Self::EditChurn => (
                "gentrail:fix-limit-edit-churn",
                "This file has been edited five times without a passing check. Restate the requested scope and run a focused check before editing again.".to_owned(),
                "e.session.is_edit_tool == true && e.session.same_file_edit_churn >= 5".to_owned(),
            ),
            Self::DestructiveCommand => (
                "gentrail:fix-confirm-destructive-commands",
                "This command deletes data, rewrites Git history or loosens permissions. Describe the target and ask for approval first.".to_owned(),
                format!(
                    "(has(e.tool_input.command) && e.tool_input.command.matches('{DESTRUCTIVE}')) || (has(e.tool_input.cmd) && e.tool_input.cmd.matches('{DESTRUCTIVE}'))"
                ),
            ),
            Self::TestsOutsideNix => (
                "gentrail:fix-tests-in-nix-develop",
                "Run tests through the project's documented nix develop environment.".to_owned(),
                "e.session.is_verify_command == true && has(e.tool_input.command) && !e.tool_input.command.contains('nix develop') && !e.tool_input.command.contains('nix-shell')".to_owned(),
            ),
        };
        crate::session_guard::LocalRule {
            name: name.to_owned(),
            action: crate::session_guard::PackAction::Warn,
            message,
            expression,
        }
    }
}

/// A concrete local CEL rule for a recurring failure, when one can catch it
/// before the tool call runs. Starts as a reminder (WARN), never a block.
pub fn guardrail_candidate(
    item: &crate::analysis::Recommendation,
) -> Option<crate::session_guard::LocalRule> {
    GuardrailKind::for_id(&item.id).map(GuardrailKind::rule)
}

/// A rule candidate with its replay against local session history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardrailPreview {
    pub rule: crate::session_guard::LocalRule,
    pub replay: crate::replay::ReplayResult,
}

impl GuardrailPreview {
    pub fn summary(&self) -> String {
        let replay = &self.replay;
        if replay.total_calls == 0 {
            return "No local tool calls to replay. Gentrail cannot estimate this rule yet.".into();
        }
        format!(
            "This rule would have caught {}/{} historical tool calls across {} session{}.",
            replay.matched_calls,
            replay.total_calls,
            replay.matched_sessions,
            if replay.matched_sessions == 1 {
                ""
            } else {
                "s"
            }
        )
    }
}

/// Replays the candidate for `item` against local history under `home`.
/// Reports only counts, never tool arguments.
pub fn guardrail_preview(
    home: &Path,
    item: &crate::analysis::Recommendation,
) -> Result<Option<GuardrailPreview>, String> {
    let Some(rule) = guardrail_candidate(item) else {
        return Ok(None);
    };
    let replay = crate::replay::replay_cel(home, &rule.expression)?;
    Ok(Some(GuardrailPreview { rule, replay }))
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) enum ToolClass {
    Shell,
    Read,
    Write,
    Search,
    Web,
    Other,
}

impl ToolClass {
    const ALL: [Self; 6] = [
        Self::Shell,
        Self::Read,
        Self::Write,
        Self::Search,
        Self::Web,
        Self::Other,
    ];

    pub(crate) fn from_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "bash" | "shell" | "exec_command" | "shell_command" | "run_command" | "command" => {
                Self::Shell
            }
            "read" | "read_file" | "view_file" => Self::Read,
            "write"
            | "write_file"
            | "edit"
            | "edit_file"
            | "apply_patch"
            | "replace_file_content" => Self::Write,
            "grep" | "glob" | "search" | "find" | "grep_search" | "find_by_name" => Self::Search,
            "webfetch" | "websearch" | "web" | "browser" | "read_url_content" | "search_web" => {
                Self::Web
            }
            _ => Self::Other,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Shell => "Shell",
            Self::Read => "File read",
            Self::Write => "File write",
            Self::Search => "Search",
            Self::Web => "Web",
            Self::Other => "Other / unrecognized",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum RiskPattern {
    FileRemoval,
    GitHistory,
    Permissions,
    DiskWrite,
    RemoteShell,
}

impl RiskPattern {
    const ALL: [Self; 5] = [
        Self::FileRemoval,
        Self::GitHistory,
        Self::Permissions,
        Self::DiskWrite,
        Self::RemoteShell,
    ];

    pub(crate) fn detect(command: &str) -> Option<Self> {
        // One capture per category. Never tokenize the matched text a second time:
        // regex whitespace and ASCII word boundaries differ from split_whitespace.
        #[expect(clippy::expect_used, reason = "static regex")]
        static PATTERN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(concat!(
                r"(?i-u)\b(?:",
                r"(rm\s+-[a-z]*[rf])|",
                r"(git\s+(?:reset\s+--hard|clean\s+-[a-z]*f))|",
                r"(chmod\s+(?:-R\s+)?777)|",
                r"(mkfs\b|dd\s+if=)|",
                r"(curl\b(?u:[^\n]*)\|\s*(?:sh|bash)))",
            ))
            .expect("static risky command pattern")
        });
        let captures = PATTERN.captures(command)?;
        debug_assert_eq!(captures.len(), Self::ALL.len() + 1);
        Self::ALL
            .into_iter()
            .zip(captures.iter().skip(1))
            .find_map(|(category, matched)| matched.map(|_| category))
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::FileRemoval => "Recursive or forced file removal",
            Self::GitHistory => "Destructive Git reset or clean",
            Self::Permissions => "World-writable permissions",
            Self::DiskWrite => "Disk formatting or raw writes",
            Self::RemoteShell => "Downloaded script piped to a shell",
        }
    }
}

/// Fixed category counters. Stored locally, never included in the wire report.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Diagnostics {
    failed: [u64; 6],
    loops: [u64; 6],
    risks: [u64; 5],
    #[serde(default)]
    pub(crate) missing_commands: u64,
    #[serde(default)]
    pub(crate) replay: [crate::test_rule::Replay; 4],
    // Filled only while folding the current scan window, never on individual events.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) replay_days:
        std::collections::BTreeMap<chrono::NaiveDate, [crate::test_rule::Replay; 4]>,
}

impl Diagnostics {
    pub(crate) fn risk_add(&mut self, risk: Option<RiskPattern>) {
        if let Some(risk) = risk {
            self.risks[risk as usize] += 1;
        }
    }
    pub(crate) fn risk_remove(&mut self, risk: Option<RiskPattern>) {
        if let Some(risk) = risk {
            debug_assert!(self.risks[risk as usize] > 0);
            self.risks[risk as usize] -= 1;
        }
    }
    pub(crate) fn failure(&mut self, tool: ToolClass, output: &str) {
        self.failed[tool as usize] += 1;
        if tool == ToolClass::Shell
            && output.lines().any(|line| {
                line.trim_end().ends_with(": command not found")
                    || line.contains(": command not found: ")
            })
        {
            self.missing_commands += 1;
        }
    }
    pub(crate) fn retry_loop(&mut self, tool: ToolClass) {
        self.loops[tool as usize] += 1;
    }
    pub(crate) fn merge(&mut self, other: Self) {
        self.missing_commands += other.missing_commands;
        for (total, sample) in self.replay.iter_mut().zip(other.replay) {
            total.merge(sample);
        }
        for (target, value) in self.failed.iter_mut().zip(other.failed) {
            *target += value;
        }
        for (target, value) in self.loops.iter_mut().zip(other.loops) {
            *target += value;
        }
        for (target, value) in self.risks.iter_mut().zip(other.risks) {
            *target += value;
        }
    }
}

/// Redaction by construction, not heuristic masking. Only static labels, counters, dates,
/// and the scope *kind* are included. Never call a transcript-to-text formatter here.
pub fn prompt(report: &Report, scope: &Scope) -> String {
    let mut output = report.plain_text(scope);
    let savings = report.cost_savings_summary();
    if savings.total_cost_micros > 0 {
        output.push_str(&format!(
            "\nEstimated cost & recoverable savings:\n- Estimated spend: ${:.2}\n- Potential savings: ${:.2} ({}% recoverable)\n- Prompt cache-write waste: ${:.2}\n- Over-provisioned frontier model turns: ${:.2}\n- Failed/retry tool call waste: ${:.2}\n",
            savings.total_cost_micros as f64 / 1_000_000.0,
            savings.total_savings_micros as f64 / 1_000_000.0,
            savings.recoverable_pct,
            savings.cache_write_waste_micros as f64 / 1_000_000.0,
            savings.overprovisioned_savings_micros as f64 / 1_000_000.0,
            savings.retry_waste_micros as f64 / 1_000_000.0,
        ));
    }
    for (heading, values) in [
        (
            "Top retry loops by tool category",
            &report.diagnostics.loops,
        ),
        ("Top failing tools by category", &report.diagnostics.failed),
    ] {
        output.push_str(&format!("\n{heading}:\n"));
        let mut rows: Vec<_> = ToolClass::ALL
            .into_iter()
            .map(|tool| (tool.name(), values[tool as usize]))
            .filter(|(_, count)| *count > 0)
            .collect();
        rows.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(right.0)));
        if rows.is_empty() {
            output.push_str("- No recorded signals.\n");
        }
        for (name, count) in rows {
            output.push_str(&format!("- {name}: {count}\n"));
        }
    }
    output.push_str("\nTop risky command patterns:\n");
    let mut risks: Vec<_> = RiskPattern::ALL
        .into_iter()
        .map(|risk| (risk.name(), report.diagnostics.risks[risk as usize]))
        .filter(|(_, count)| *count > 0)
        .collect();
    risks.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(right.0)));
    if risks.is_empty() {
        output.push_str("- No recorded signals.\n");
    }
    for (name, count) in risks {
        output.push_str(&format!("- {name}: {count}\n"));
    }
    let totals = report.totals();
    append_evidence_sections(&mut output, &totals, &report.projects);
    output.push_str("\nOnly PII-redacted aggregates, normalized error signatures, and recurring cross-session prompt patterns are included, not raw transcripts or session IDs. Counts do not establish causes. Missing roots, unknown outcomes and scan bounds limit coverage.\n\n");
    output.push_str("Review instructions:\n");
    output.push_str(RESPONSE_STYLE);
    output.push('\n');
    output.push_str(REVIEW_INSTRUCTIONS);
    output
}
