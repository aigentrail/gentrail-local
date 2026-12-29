//! Problems that name their subject: a model, a purpose, a tool or a project.
//!
//! These are not recommendations. A name comes from a session file, so it is
//! data and can hold anything, such as an instruction for an agent. It is kept
//! only here, next to the fixed title and step, and nothing in this module is
//! written to an instruction file or put into a prompt.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "findings_tests.rs"]
mod tests;

use crate::agent::{Diagnostics, ToolApprovals};
use crate::comparison::Measure;
use crate::events::Event;
use crate::repeats::{What, above_limits};
pub(crate) use crate::report::Session;
use crate::report::{
    CallOutcomes, Counts, Projects, Report, Source, SupportingUsage, ToolStats, format_count,
};
pub use crate::report::{Facts, ModelCalls, Problem, PurposeSpend, SessionRow, ToolDenials};
pub use crate::source::plain_name;
use crate::taxonomy::ToolClass;
use crate::usage::{LocalCounts, LocalCoverage, UNKNOWN_MODEL, match_parts, usd, usd_number};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const FAILING_CALLS_MIN: u64 = 50;
const FAILING_FAILED_MIN: u64 = 10;
const FAILING_PERCENT_MIN: u64 = 10;
// The same two limits as on Home.
const FAILING_TOOL_FAILED_MIN: u64 = 10;
const FAILING_TOOL_PERCENT_MIN: u64 = 15;
const BACKGROUND_MICROS_MIN: u64 = 1_000_000;
/// Without a price the amount can't be checked, so the requests are counted.
const BACKGROUND_UNPRICED_REQUESTS_MIN: u64 = 50;
const DENIED_MIN: u64 = 5;
const PRICED_SESSIONS_MIN: u64 = 20;
const TOP_SHARE_PERCENT_MIN: u64 = 50;
const SPEND_MICROS_MIN: u64 = 25_000_000;
const SESSION_ROWS_MAX: usize = 10;

impl Session {
    /// The list prices of each model in the session, to see later if they changed.
    pub(crate) fn prices(&self) -> impl Iterator<Item = (String, String)> {
        self.models.iter().filter_map(|model| {
            let rates: Vec<_> = crate::model_prices::all_prices(model)
                .flat_map(|price| {
                    [
                        price.input,
                        price.output,
                        price.cache_read,
                        price.cache_write,
                    ]
                })
                .collect();
            (!rates.is_empty()).then(|| (model.clone(), format!("{rates:?}")))
        })
    }

    /// What a comparison keeps of the models: the list prices, or for a session
    /// that is left out of the costs the models without one, each with an empty
    /// price.
    pub(crate) fn compared_prices(&self) -> Vec<(String, String)> {
        if self.cost_micros.is_some() {
            return self.prices().collect();
        }
        let unpriced = |model: &&String| crate::model_prices::lookup(model).is_none();
        let models = self.models.iter().filter(unpriced);
        models.map(|model| (model.clone(), String::new())).collect()
    }
}

impl Facts {
    /// Adds the approvals of one session file. Only its events have them.
    pub(crate) fn add_approvals<'a>(
        &mut self,
        agent: Source,
        events: impl Iterator<Item = &'a Event>,
    ) {
        let mut first = DateTime::<Utc>::MAX_UTC;
        let mut tools = BTreeMap::<String, ToolApprovals>::new();
        for event in events {
            first = first.min(event.timestamp);
            for (name, seen) in event
                .diagnostics
                .approvals
                .iter()
                .flat_map(|all| &all.tools)
            {
                let tool = tools.entry(plain_name(name)).or_default();
                tool.requests += seen.requests;
                tool.denied_no_ui += seen.denied_no_ui;
            }
        }
        if !tools.is_empty() {
            self.approvals.push((agent, first, tools));
        }
    }

    /// Adds the calls by tool of one session file.
    pub(crate) fn add_tools(&mut self, agent: Source, counts: &Counts, projects: &Projects) {
        if !counts.tool_stats.is_empty() {
            let spans = projects.values().filter_map(|metrics| metrics.span);
            let first = spans.map(|(first, _)| first).min();
            self.tools.push((agent, first, counts.tool_stats.clone()));
        }
    }

    /// Adds the part of one session file that is inside the report window.
    pub(crate) fn add(&mut self, agent: Source, projects: &Projects) {
        for (project, metrics) in projects {
            let check = (!metrics.checks.is_empty()).then_some(self.checks.len());
            let checks = metrics.checks.iter().cloned();
            self.checks.extend(checks.map(|checks| (agent, checks)));
            let known = self.agents.entry(agent).or_default();
            for (purpose, usage) in &metrics.supporting {
                known
                    .supporting
                    .entry(purpose.clone())
                    .or_default()
                    .merge(usage);
            }
            for (model, calls) in &metrics.call_outcomes {
                known
                    .call_outcomes
                    .entry(model.clone())
                    .or_default()
                    .merge(calls);
            }
            if metrics.sessions == 0 {
                continue;
            }
            let usage = metrics.usage();
            self.sessions.push(Session {
                agent,
                project: plain_name(project),
                first: metrics.span.map(|(first, _)| first),
                date: metrics.span.map(|(_, last)| last.date_naive()),
                cost_micros: usage.cost_micros.filter(|_| !usage.partial_cost),
                calls: metrics.call_outcomes.clone(),
                supporting: metrics.supporting.clone(),
                models: metrics.models.clone(),
                active_ms: metrics.active_ms,
                check,
            });
        }
    }
}

fn percent(part: u64, total: u64) -> u64 {
    // Rounded, as in the comparison before and after a change.
    part.saturating_mul(100)
        .saturating_add(total / 2)
        .checked_div(total)
        .unwrap_or(0)
}

fn label(agent: Source) -> &'static str {
    agent.identity().1
}

fn failing_step(agent: Source) -> &'static str {
    match agent {
        Source::Omp => "Set a fallback for this model in omp, under `retry.fallbackChains`.",
        _ => {
            "Use another model until its calls succeed again, and check your key and the provider's status."
        }
    }
}

/// One agent can write a tool as `Bash` and another one as `bash`.
fn tool_key(name: &str) -> String {
    plain_name(name).to_lowercase()
}

/// The calls of this tool, however an agent writes its name.
pub(crate) fn calls_of(tools: &BTreeMap<String, ToolStats>, tool: &str) -> CallOutcomes {
    let key = tool_key(tool);
    let mut calls = CallOutcomes::default();
    for (_, stats) in tools.iter().filter(|(name, _)| tool_key(name) == key) {
        calls.merge(&outcomes(stats));
    }
    calls
}

fn outcomes(stats: &ToolStats) -> CallOutcomes {
    CallOutcomes {
        calls: stats.calls,
        failed: stats.failures,
    }
}

fn failing_tool_step(tool: &str) -> &'static str {
    match ToolClass::from_name(tool) {
        ToolClass::Shell => {
            "Look at the first failed command and fix its cause. Then write your build, test and lint commands in the agent's instruction file, so it runs the right ones the first time."
        }
        _ => {
            "Look at the first failed call. Check its input, the working directory, the permissions and the setup of this tool, and fix the cause once."
        }
    }
}

fn background_step(agent: Source, purpose: &str) -> &'static str {
    match (agent, purpose) {
        (Source::Omp, "composer-prediction") => {
            "To stop these requests, run `omp config set composer.predictions false`."
        }
        (Source::Omp, _) => "Look in `omp config list` for the feature that makes these requests.",
        _ => "Look in the agent's settings for the feature that makes these requests.",
    }
}

fn approval_step(agent: Source) -> &'static str {
    match agent {
        Source::Omp => {
            "Decide on this one tool in omp's `tools.approval` setting, or run the job where you can answer. Allowing it lets omp run it without asking."
        }
        _ => {
            "Decide on this one tool in the agent's approval settings, or run the job where you can answer. Allowing it lets the agent run it without asking."
        }
    }
}

const SESSIONS_STEP: &str =
    "Open these sessions and see what made them long. Start a new session for a new task.";
const FAILED_COST: &str = "A failed call usually records no tokens.";
const TOOL_COST: &str = "The estimate for failed calls covers all tools together.";
const DENIED_COST: &str = "A denied call records no cost of its own.";
const NO_PRICE: &str = "Some requests have no list price.";
const REPEATED_MAX: usize = 5;
const REPEATED_COST: &str = "It is part of the cost of these sessions.";

fn repeated_step(what: What) -> &'static str {
    match what {
        What::Delegation => {
            "Ask the agent to reuse the first answer, unless something outside the project changed."
        }
        What::Read => {
            "Ask the agent to note what it needs from a large file, and to read only the missing lines later."
        }
        What::Search => {
            "Ask the agent to note the matches it needs, or to search in one folder first."
        }
        What::TakenBack => "Ask for a short plan before the agent changes this file again.",
    }
}

impl Problem {
    pub(crate) fn measure(&self) -> Measure {
        match self {
            Self::FailingModel { .. } | Self::FailingTool { .. } => Measure::FailingModel,
            Self::BackgroundSpend { .. } => Measure::BackgroundSpend,
            Self::ApprovalDeadEnd { .. } => Measure::ApprovalDeadEnd,
            Self::SessionCosts { .. } => Measure::SessionCosts,
            Self::Repeated { .. } => Measure::Matches,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::FailingModel { .. } => "failing_model",
            Self::FailingTool { .. } => "failing_tool",
            Self::BackgroundSpend { .. } => "background_spend",
            Self::ApprovalDeadEnd { .. } => "approval_dead_end",
            Self::SessionCosts { .. } => "session_costs",
            Self::Repeated { what, .. } => match what {
                What::Delegation => "repeated_delegation",
                What::Read => "later_reread",
                What::Search => "later_repeated_search",
                What::TakenBack => "edits_taken_back",
            },
        }
    }

    /// Empty when the problem is about all agents.
    pub(crate) fn agents(&self) -> Vec<Source> {
        match self {
            Self::FailingModel { agents, .. } | Self::FailingTool { agents, .. } => {
                agents.iter().map(|row| row.agent).collect()
            }
            Self::BackgroundSpend { agents, .. } => agents.iter().map(|row| row.agent).collect(),
            Self::ApprovalDeadEnd { agents, .. } => agents.iter().map(|row| row.agent).collect(),
            Self::Repeated { agents, .. } => agents.iter().map(|row| row.agent).collect(),
            Self::SessionCosts { .. } => Vec::new(),
        }
    }

    /// The same for the same problem in a later scan. omp has its own steps, so
    /// it has its own entries.
    pub fn id(&self) -> String {
        if let Self::Repeated { name, project, .. } = self {
            return format!("{}/any/{project}/{name}", self.kind());
        }
        // All agents share the step, and the next scan can find another spelling.
        if let Self::FailingTool { tool, .. } = self {
            return format!("{}/any/{}", self.kind(), tool_key(tool));
        }
        let step = if self.agents().contains(&Source::Omp) {
            "omp"
        } else {
            "any"
        };
        let name = self.subject().map_or("", |(_, name)| name);
        format!("{}/{step}/{name}", self.kind())
    }

    pub fn title(&self) -> &'static str {
        match self {
            Self::FailingModel { .. } => "A model fails often",
            Self::FailingTool { .. } => "A tool fails often",
            Self::BackgroundSpend { .. } => "Requests beside the conversation",
            Self::ApprovalDeadEnd { .. } => "Approvals that nobody could answer",
            Self::SessionCosts { .. } => "A few sessions hold most of the spend",
            Self::Repeated { what, .. } => match what {
                What::Delegation => "The same task was given to a subagent again",
                What::Read => "The same file was read again later",
                What::Search => "The same search ran again later",
                What::TakenBack => "Edits were taken back",
            },
        }
    }

    /// The one thing to do. It never holds a name from a session.
    pub fn action(&self) -> &'static str {
        match self {
            Self::FailingModel { agents, .. } => {
                failing_step(first(agents.iter().map(|a| a.agent)))
            }
            Self::FailingTool { tool, .. } => failing_tool_step(tool),
            Self::BackgroundSpend { purpose, agents } => {
                background_step(first(agents.iter().map(|a| a.agent)), purpose)
            }
            Self::ApprovalDeadEnd { agents, .. } => {
                approval_step(first(agents.iter().map(|a| a.agent)))
            }
            Self::SessionCosts { .. } => SESSIONS_STEP,
            Self::Repeated { what, .. } => repeated_step(*what),
        }
    }

    /// The name that the problem is about, with what kind of name it is.
    pub fn subject(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::FailingModel { model, .. } => Some(("model", model)),
            Self::FailingTool { tool, .. } => Some(("tool", tool)),
            Self::BackgroundSpend { purpose, .. } => Some(("purpose", purpose)),
            Self::ApprovalDeadEnd { tool, .. } => Some(("tool", tool)),
            Self::SessionCosts { .. } => None,
            Self::Repeated {
                what,
                name,
                project,
                ..
            } => Some(match what {
                What::Delegation => ("agent_type", name),
                What::Read | What::TakenBack => ("file", name),
                What::Search => ("project", project),
            }),
        }
    }

    pub fn headline(&self) -> String {
        match self.subject() {
            Some((_, name)) => format!("{}: {name}", self.title()),
            None => self.title().to_owned(),
        }
    }

    /// The counts and amounts, one line each. The same numbers are in the JSON.
    pub fn details(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<String> {
        match self {
            Self::FailingModel { agents, others, .. }
            | Self::FailingTool { agents, others, .. } => {
                let tool = matches!(self, Self::FailingTool { .. });
                let (one, many) = if tool {
                    ("tool", "tools")
                } else {
                    ("model", "models")
                };
                let mut lines: Vec<_> = agents
                    .iter()
                    .map(|row| {
                        format!(
                            "{}: {} of {} calls failed ({}%).",
                            label(row.agent),
                            format_count(row.failed),
                            format_count(row.calls),
                            percent(row.failed, row.calls)
                        )
                    })
                    .collect();
                lines.push(match others {
                    Some(other) => format!(
                        "Your other {many}: {} of {} calls failed ({}%).",
                        format_count(other.failed),
                        format_count(other.calls),
                        percent(other.failed, other.calls)
                    ),
                    None => format!("No other {one} to compare with."),
                });
                let reason = if tool { TOOL_COST } else { FAILED_COST };
                lines.push(format!("Cost of the failed calls: unknown. {reason}"));
                lines
            }
            Self::BackgroundSpend { agents, .. } => agents
                .iter()
                .map(|row| {
                    let usage = row.usage;
                    let cost = if usage.tokens == usage.unpriced_tokens {
                        format!("cost unknown. {NO_PRICE}")
                    } else if usage.unpriced_tokens > 0 {
                        format!("at least {}. {NO_PRICE}", usd(usage.cost_micros))
                    } else {
                        format!("{}.", usd(usage.cost_micros))
                    };
                    format!(
                        "{}: {} {} from {} to {}, {cost}",
                        label(row.agent),
                        format_count(usage.requests),
                        if usage.requests == 1 {
                            "request"
                        } else {
                            "requests"
                        },
                        start.format("%Y-%m-%d"),
                        end.format("%Y-%m-%d"),
                    )
                })
                .collect(),
            Self::ApprovalDeadEnd { agents, .. } => agents
                .iter()
                .map(|row| {
                    format!(
                        "{}: {} of {} requests were denied because there was no interactive UI.",
                        label(row.agent),
                        format_count(row.denied),
                        format_count(row.requests)
                    )
                })
                .collect(),
            Self::SessionCosts {
                priced,
                unknown,
                total_micros,
                top_sessions,
                top_micros,
                sessions,
            } => {
                let mut lines = vec![format!(
                    "{} of {} sessions with a known cost (the top 10%) made {}% of {} ({}).",
                    format_count(*top_sessions),
                    format_count(*priced),
                    percent(*top_micros, *total_micros),
                    usd(*total_micros),
                    usd(*top_micros),
                )];
                if *unknown > 0 {
                    lines.push(format!(
                        "Left out, because their cost is unknown: {} {}.",
                        format_count(*unknown),
                        if *unknown == 1 { "session" } else { "sessions" }
                    ));
                }
                lines.extend(sessions.iter().map(|row| {
                    format!(
                        "  {}  {}  {}  {}",
                        usd(row.cost_micros),
                        row.date
                            .map_or_else(|| "no date".to_owned(), |date| date.to_string()),
                        label(row.agent),
                        row.project
                    )
                }));
                let more = top_sessions.saturating_sub(sessions.len() as u64);
                if more > 0 {
                    lines.push(format!("  and {} more", format_count(more)));
                }
                lines
            }
            Self::Repeated {
                what,
                project,
                agents,
                ..
            } => {
                let mut lines: Vec<_> = agents
                    .iter()
                    .map(|row| {
                        let place = match what {
                            What::Read | What::TakenBack => format!(" in {project}"),
                            What::Delegation | What::Search => String::new(),
                        };
                        let size = match what {
                            What::Read => {
                                format!(", {} characters read again", format_count(row.characters))
                            }
                            What::Search => format!(
                                ", {} characters returned again",
                                format_count(row.characters)
                            ),
                            What::Delegation | What::TakenBack => match row.cost_micros {
                                Some(micros) => format!(", {}", usd(micros)),
                                None => String::new(),
                            },
                        };
                        format!(
                            "{}: {} times in {} sessions{place}{size}.",
                            label(row.agent),
                            format_count(row.times),
                            format_count(row.sessions),
                        )
                    })
                    .collect();
                lines.push(
                    match what {
                        What::Delegation => {
                            "Each time, an earlier run had finished, and the history shows no new request and no changed file since that run began."
                        }
                        What::Read => {
                            "Each time, the text was the same, and the history shows no edit of the file and no summary of the conversation in between."
                        }
                        What::Search => {
                            "Each time, the matches were the same, and the history shows no edit and no summary of the conversation in between."
                        }
                        What::TakenBack => {
                            "Each time, a later edit put back the exact text that an earlier one had replaced. This can be on purpose, such as to see a test fail."
                        }
                    }
                    .to_owned(),
                );
                let unknown = agents.iter().filter(|row| row.cost_micros.is_none());
                let unknown: Vec<_> = unknown.map(|row| label(row.agent)).collect();
                if unknown.len() == agents.len() {
                    lines.push(format!("Cost: unknown. {REPEATED_COST}"));
                } else if !unknown.is_empty() {
                    let agents = unknown.join(" and ");
                    lines.push(format!("Cost for {agents}: unknown. {REPEATED_COST}"));
                }
                lines
            }
        }
    }

    /// The entry in `scan --json`.
    pub fn json(&self) -> Value {
        let impact = |usd: Option<u64>, reason: Option<&str>| json!({"usd": usd.map(usd_number), "reason": reason});
        let mut entry = match self {
            Self::FailingModel { agents, others, .. }
            | Self::FailingTool { agents, others, .. } => {
                let (key, reason) = match self {
                    Self::FailingTool { .. } => ("other_tools", TOOL_COST),
                    _ => ("other_models", FAILED_COST),
                };
                json!({
                    "agents": agents.iter().map(|row| json!({
                        "agent": row.agent,
                        "calls": row.calls,
                        "failed": row.failed,
                        "failed_pct": percent(row.failed, row.calls),
                    })).collect::<Vec<_>>(),
                    key: others.map(|other| json!({
                        "calls": other.calls,
                        "failed": other.failed,
                        "failed_pct": percent(other.failed, other.calls),
                    })),
                    "impact": impact(None, Some(reason)),
                })
            }
            Self::BackgroundSpend { agents, .. } => {
                let mut total = SupportingUsage::default();
                for row in agents {
                    total.merge(&row.usage);
                }
                let known = (total.tokens > total.unpriced_tokens).then_some(total.cost_micros);
                json!({
                    "agents": agents.iter().map(|row| json!({
                        "agent": row.agent,
                        "requests": row.usage.requests,
                        "estimated_cost_usd": (row.usage.tokens > row.usage.unpriced_tokens)
                            .then(|| usd_number(row.usage.cost_micros)),
                        "cost_complete": row.usage.unpriced_tokens == 0,
                    })).collect::<Vec<_>>(),
                    "impact": impact(known, (total.unpriced_tokens > 0).then_some(NO_PRICE)),
                })
            }
            Self::ApprovalDeadEnd { agents, .. } => json!({
                "agents": agents.iter().map(|row| json!({
                    "agent": row.agent,
                    "requests": row.requests,
                    "denied_no_interactive_ui": row.denied,
                })).collect::<Vec<_>>(),
                "impact": impact(None, Some(DENIED_COST)),
            }),
            Self::SessionCosts {
                priced,
                unknown,
                total_micros,
                top_sessions,
                top_micros,
                sessions,
            } => json!({
                "priced_sessions": priced,
                "unknown_cost_sessions": unknown,
                "total_usd": usd_number(*total_micros),
                "top_sessions": top_sessions,
                "top_usd": usd_number(*top_micros),
                "top_share_pct": percent(*top_micros, *total_micros),
                "sessions": sessions.iter().map(|row| json!({
                    "agent": row.agent,
                    "project": row.project,
                    "date": row.date,
                    "estimated_cost_usd": usd_number(row.cost_micros),
                })).collect::<Vec<_>>(),
                "impact": impact(Some(*top_micros), None),
            }),
            Self::Repeated {
                what,
                project,
                agents,
                ..
            } => {
                let known = agents
                    .iter()
                    .map(|row| row.cost_micros)
                    .sum::<Option<u64>>();
                json!({
                    "agents": agents.iter().map(|row| json!({
                        "agent": row.agent,
                        "times": row.times,
                        "sessions": row.sessions,
                        "characters": matches!(what, What::Read | What::Search)
                            .then_some(row.characters),
                        "usd": row.cost_micros.map(usd_number),
                    })).collect::<Vec<_>>(),
                    "project": (*what != What::Delegation).then_some(project),
                    "impact": impact(known, known.is_none().then_some(REPEATED_COST)),
                })
            }
        };
        entry["kind"] = self.kind().into();
        entry["title"] = self.title().into();
        entry["action"] = self.action().into();
        entry["subject"] = self
            .subject()
            .map(|(kind, name)| json!({"type": kind, "name": name}))
            .into();
        entry
    }
}

/// Every entry has at least one agent, and all of them have the same step.
fn first(mut agents: impl Iterator<Item = Source>) -> Source {
    agents.next().unwrap_or(Source::Omp)
}

/// Agents share an entry when the name and the step are the same.
fn by_advice<T>(
    rows: impl IntoIterator<Item = (String, &'static str, T)>,
) -> impl Iterator<Item = (String, Vec<T>)> {
    let mut entries = BTreeMap::<(String, &'static str), Vec<T>>::new();
    for (name, step, row) in rows {
        entries.entry((name, step)).or_default().push(row);
    }
    entries.into_iter().map(|((name, _), rows)| (name, rows))
}

fn failing_models(facts: &Facts) -> Vec<Problem> {
    let mut models = BTreeMap::<(Source, String), CallOutcomes>::new();
    for (&agent, metrics) in &facts.agents {
        for (model, calls) in &metrics.call_outcomes {
            models
                .entry((agent, plain_name(model)))
                .or_default()
                .merge(calls);
        }
    }
    let failing = models
        .iter()
        .filter(|((_, model), calls)| {
            model != UNKNOWN_MODEL
                && !model.is_empty()
                && calls.calls >= FAILING_CALLS_MIN
                && calls.failed >= FAILING_FAILED_MIN
                && calls.failed.saturating_mul(100)
                    >= calls.calls.saturating_mul(FAILING_PERCENT_MIN)
        })
        .map(|((agent, model), calls)| {
            let row = ModelCalls {
                agent: *agent,
                calls: calls.calls,
                failed: calls.failed,
            };
            (model.clone(), failing_step(*agent), row)
        });
    let mut problems: Vec<_> = by_advice(failing)
        .map(|(model, agents)| {
            let mut others = CallOutcomes::default();
            for ((_, other), calls) in &models {
                if *other != model {
                    others.merge(calls);
                }
            }
            Problem::FailingModel {
                model,
                agents,
                others: (others.calls > 0).then_some(others),
            }
        })
        .collect();
    problems.sort_by_key(|problem| match problem {
        Problem::FailingModel { agents, .. } => {
            std::cmp::Reverse(agents.iter().map(|row| row.failed).sum::<u64>())
        }
        _ => std::cmp::Reverse(0),
    });
    problems
}

/// Only the worst one, as on Home. The next one shows when this one is fixed.
fn failing_tool(facts: &Facts) -> Option<Problem> {
    let mut tools = BTreeMap::<String, BTreeMap<Source, CallOutcomes>>::new();
    let mut spellings = BTreeMap::<(String, String), u64>::new();
    for (agent, _, stats) in &facts.tools {
        for (name, stats) in stats {
            let key = tool_key(name);
            *spellings
                .entry((key.clone(), plain_name(name)))
                .or_default() += stats.calls;
            let agents = tools.entry(key).or_default();
            agents.entry(*agent).or_default().merge(&outcomes(stats));
        }
    }
    let total = |agents: &BTreeMap<Source, CallOutcomes>| {
        let mut all = CallOutcomes::default();
        agents.values().for_each(|calls| all.merge(calls));
        all
    };
    let (key, _) = tools
        .iter()
        .map(|(key, agents)| (key, total(agents)))
        .filter(|(key, calls)| {
            !key.is_empty()
                && calls.failed >= FAILING_TOOL_FAILED_MIN
                && calls.failed.saturating_mul(100)
                    >= calls.calls.saturating_mul(FAILING_TOOL_PERCENT_MIN)
        })
        .max_by_key(|(key, calls)| (calls.failed, std::cmp::Reverse(*key)))?;
    let mut others = CallOutcomes::default();
    for (_, agents) in tools.iter().filter(|(other, _)| *other != key) {
        others.merge(&total(agents));
    }
    let names = spellings.iter().filter(|((name, _), _)| name == key);
    let ((_, tool), _) =
        names.max_by_key(|((_, name), calls)| (**calls, std::cmp::Reverse(name)))?;
    let row = |(agent, calls): (&Source, &CallOutcomes)| ModelCalls {
        agent: *agent,
        calls: calls.calls,
        failed: calls.failed,
    };
    Some(Problem::FailingTool {
        tool: tool.clone(),
        agents: tools[key].iter().map(row).collect(),
        others: (others.calls > 0).then_some(others),
    })
}

fn background_spend(facts: &Facts) -> Vec<Problem> {
    let purposes = facts.agents.iter().flat_map(|(&agent, metrics)| {
        metrics
            .supporting
            .iter()
            .filter_map(move |(purpose, usage)| {
                let unpriced = usage.tokens == usage.unpriced_tokens;
                let large = usage.cost_micros >= BACKGROUND_MICROS_MIN
                    || (unpriced && usage.requests >= BACKGROUND_UNPRICED_REQUESTS_MIN);
                let name = plain_name(purpose);
                let step = background_step(agent, &name);
                let row = PurposeSpend {
                    agent,
                    usage: *usage,
                };
                large.then_some((name, step, row))
            })
    });
    let mut problems: Vec<_> = by_advice(purposes)
        .map(|(purpose, agents)| Problem::BackgroundSpend { purpose, agents })
        .collect();
    problems.sort_by_key(|problem| match problem {
        Problem::BackgroundSpend { agents, .. } => {
            std::cmp::Reverse(agents.iter().map(|row| row.usage.cost_micros).sum::<u64>())
        }
        _ => std::cmp::Reverse(0),
    });
    problems
}

fn approval_dead_ends<'a>(agents: impl Iterator<Item = (Source, &'a Diagnostics)>) -> Vec<Problem> {
    let tools = agents.flat_map(|(agent, diagnostics)| {
        diagnostics
            .approvals
            .iter()
            .flat_map(|approvals| &approvals.tools)
            .filter(|(_, tool)| tool.denied_no_ui >= DENIED_MIN)
            .map(move |(name, tool)| {
                let row = ToolDenials {
                    agent,
                    requests: tool.requests,
                    denied: tool.denied_no_ui,
                };
                (plain_name(name), approval_step(agent), row)
            })
    });
    let mut problems: Vec<_> = by_advice(tools)
        .map(|(tool, agents)| Problem::ApprovalDeadEnd { tool, agents })
        .collect();
    problems.sort_by_key(|problem| match problem {
        Problem::ApprovalDeadEnd { agents, .. } => {
            std::cmp::Reverse(agents.iter().map(|row| row.denied).sum::<u64>())
        }
        _ => std::cmp::Reverse(0),
    });
    problems
}

fn session_costs(facts: &Facts) -> Option<Problem> {
    let mut priced: Vec<_> = facts
        .sessions
        .iter()
        .filter_map(|session| {
            Some(SessionRow {
                agent: session.agent,
                project: session.project.clone(),
                date: session.date,
                cost_micros: session.cost_micros?,
            })
        })
        .collect();
    let count = priced.len() as u64;
    let total: u64 = priced.iter().map(|row| row.cost_micros).sum();
    if count < PRICED_SESSIONS_MIN || total < SPEND_MICROS_MIN {
        return None;
    }
    priced.sort_by(|a, b| {
        b.cost_micros
            .cmp(&a.cost_micros)
            .then_with(|| b.date.cmp(&a.date))
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.agent.cmp(&b.agent))
    });
    let top = priced.len().div_ceil(10);
    priced.truncate(top);
    let top_micros: u64 = priced.iter().map(|row| row.cost_micros).sum();
    if top_micros.saturating_mul(100) < total.saturating_mul(TOP_SHARE_PERCENT_MIN) {
        return None;
    }
    priced.truncate(SESSION_ROWS_MAX);
    Some(Problem::SessionCosts {
        priced: count,
        unknown: facts.sessions.len() as u64 - count,
        total_micros: total,
        top_sessions: top as u64,
        top_micros,
        sessions: priced,
    })
}

/// The largest of each kind, so that one kind can't fill the page.
fn repeated(facts: &Facts) -> Vec<Problem> {
    let mut found: Vec<_> = above_limits(facts).into_iter().collect();
    found.sort_by_key(|((what, ..), agents)| {
        let characters: u64 = agents.iter().map(|row| row.characters).sum();
        let times: u64 = agents.iter().map(|row| row.times).sum();
        (*what, std::cmp::Reverse((characters, times)))
    });
    let mut shown = BTreeMap::<What, usize>::new();
    found.retain(|((what, ..), _)| {
        let count = shown.entry(*what).or_default();
        *count += 1;
        *count <= REPEATED_MAX
    });
    found
        .into_iter()
        .map(|((what, project, name), agents)| Problem::Repeated {
            what,
            name,
            project,
            agents,
        })
        .collect()
}

pub(crate) fn build(report: &Report) -> Vec<Problem> {
    let mut problems = failing_models(&report.facts);
    problems.extend(failing_tool(&report.facts));
    problems.extend(background_spend(&report.facts));
    problems.extend(approval_dead_ends(
        report
            .by_agent
            .iter()
            .map(|(&agent, detail)| (agent, &detail.diagnostics)),
    ));
    problems.extend(session_costs(&report.facts));
    problems.extend(repeated(&report.facts));
    problems
}

/// The problems as plain text. Empty without any.
pub fn plain_text(report: &Report) -> String {
    if report.problems.is_empty() {
        return String::new();
    }
    let mut output = String::from("Named problems · last 30 days\n");
    for problem in &report.problems {
        output.push_str(&format!("\n{}\n", problem.headline()));
        for line in problem.details(report.window_start, report.window_end_exclusive) {
            output.push_str(&format!("  {line}\n"));
        }
        output.push_str(&format!("  Step: {}\n", problem.action()));
    }
    output.push('\n');
    output
}

impl Report {
    /// The report with its usage totals, for JSON output.
    pub fn with_usage(&self) -> impl Serialize {
        #[derive(Serialize)]
        struct ScanOutput<'a> {
            schema_version: u32,
            #[serde(serialize_with = "crate::report::serialize_timestamp")]
            window_start: DateTime<Utc>,
            #[serde(serialize_with = "crate::report::serialize_timestamp")]
            window_end_exclusive: DateTime<Utc>,
            claude: LocalCounts<'a>,
            codex: LocalCounts<'a>,
            pi: LocalCounts<'a>,
            omp: LocalCounts<'a>,
            agy: LocalCounts<'a>,
            coverage: LocalCoverage<'a>,
            usage: Value,
            findings: Value,
            #[serde(skip_serializing_if = "Option::is_none")]
            verification: Option<Value>,
        }
        // Naming every field makes a new one a compile error here.
        let Report {
            schema_version,
            window_start,
            window_end_exclusive,
            claude,
            codex,
            pi,
            omp,
            agy,
            coverage,
            diagnostics: _,
            projects: _,
            by_agent: _,
            facts: _,
            problems: _,
            verification,
        } = self;
        let local = |source, counts| LocalCounts {
            counts,
            local: self.local_counts(source, counts),
        };
        ScanOutput {
            schema_version: *schema_version,
            window_start: *window_start,
            window_end_exclusive: *window_end_exclusive,
            claude: local(Source::Claude, claude),
            codex: local(Source::Codex, codex),
            pi: local(Source::Pi, pi),
            omp: local(Source::Omp, omp),
            agy: local(Source::Agy, agy),
            coverage: LocalCoverage {
                totals: coverage,
                by_agent: self.coverage_by_agent(),
            },
            usage: self.usage_json(),
            findings: self.findings_json(),
            verification: verification.as_ref().map(|summary| summary.json()),
        }
    }

    /// The problems that name their subject. See `findings`.
    fn findings_json(&self) -> Value {
        self.problems.iter().map(|problem| problem.json()).collect()
    }

    /// Adds the local-only counts to a report that was serialized as is.
    pub fn add_local_counts(&self, value: &mut Value) {
        if let Some(object) = value.as_object_mut() {
            object.insert("findings".to_owned(), self.findings_json());
            if let Some(verification) = &self.verification {
                object.insert("verification".to_owned(), verification.json());
            }
        }
        if let Some(coverage) = value.get_mut("coverage").and_then(Value::as_object_mut) {
            coverage.insert("by_agent".to_owned(), self.coverage_by_agent());
        }
        if let Some(summary) = value.get_mut("summary").and_then(Value::as_object_mut) {
            let [categories, tools, pii] = match_parts(&self.totals(), &self.diagnostics);
            summary.insert("risky_command_categories".to_owned(), categories);
            summary.insert("risky_command_tools".to_owned(), tools);
            summary.insert("pii_match_categories".to_owned(), pii);
        }
        for (source, counts) in self.sources() {
            if let Some(agent) = value
                .get_mut(source.identity().0)
                .and_then(Value::as_object_mut)
            {
                agent.extend(self.local_counts(source, counts));
            }
        }
    }
}
