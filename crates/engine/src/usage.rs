//! Token and spend totals. Every page and the JSON output read them here. A total
//! that the logs don't support is `None` with a reason, never zero.
use crate::agent::{Approvals, Denial, Diagnostics, RiskPattern, ToolClass};
use crate::model_prices::{self, ModelPrice};
use crate::report::{
    AGENT_COUNT, AgentDetail, CallOutcomes, Counts, Coverage, LARGE_OUTPUT_CHARACTERS, OutputSizes,
    ProjectMetrics, Report, Source, SupportingUsage, format_count,
};
use crate::savings::{Savings, SavingsRow};
use crate::scope::Scope;
#[cfg(test)]
pub(crate) use crate::tokens::cents;
pub use crate::tokens::{Tokens, usd};
pub(crate) use crate::tokens::{UNKNOWN_MODEL, short_list, usd_number};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// One model response, from one or more log records.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub(crate) struct Response {
    /// Records with the same key describe the same response.
    pub key: Option<u64>,
    pub model: Option<String>,
    pub tokens: Tokens,
    /// The cost that the agent recorded.
    pub recorded_micros: u64,
    /// Whether every tool call only reads or searches. `None` without calls.
    pub routine: Option<bool>,
    /// Set only for a request beside the conversation. See `supporting_purpose`.
    pub purpose: Option<String>,
    /// Whether these can be the tokens of several calls. Their prompts are unknown.
    #[serde(default)]
    pub several_calls: bool,
}

const MODELS_MAX: usize = 32;

/// A purpose that the log leaves out or that isn't a plain label.
const UNKNOWN_PURPOSE: &str = "unknown";
const PURPOSES_MAX: usize = 32;

/// The label of a request beside the conversation. Text from the log only passes
/// if it can't be more than a label.
pub fn supporting_purpose(label: Option<&str>) -> String {
    label
        .filter(|label| (1..=40).contains(&label.len()))
        .filter(|label| {
            label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || matches!(byte, b'-' | b'_'))
        })
        .unwrap_or(UNKNOWN_PURPOSE)
        .to_owned()
}

/// What a request cost: what the agent recorded, or else the list price. None
/// when nobody knows it.
pub fn request_cost_micros(
    recorded_micros: u64,
    price: Option<&ModelPrice>,
    tokens: &Tokens,
) -> Option<u64> {
    // Agents record zero when they don't know the price themselves.
    Some(recorded_micros)
        .filter(|micros| *micros > 0)
        .or_else(|| price.map(|price| price.cost_micros(tokens)))
}

impl Response {
    /// Agents repeat a response while it streams, and its counts only grow.
    pub(crate) fn update(&mut self, other: Self) {
        self.tokens = self.tokens.combine(other.tokens, u64::max);
        self.recorded_micros = self.recorded_micros.max(other.recorded_micros);
        self.model = self.model.take().or(other.model);
        // A usage record can repeat an answer. It is still part of the conversation.
        self.purpose = self.purpose.take().filter(|_| other.purpose.is_some());
        self.routine = match (self.routine, other.routine) {
            (Some(a), Some(b)) => Some(a && b),
            (a, b) => a.or(b),
        };
    }

    /// Adds this response to the totals of its session.
    pub(crate) fn add_to(&self, session: &mut ProjectMetrics) {
        let tokens = self.tokens.total();
        if tokens == 0 {
            session.sessions_without_usage = 1;
            return;
        }
        session.input_tokens = session.input_tokens.saturating_add(self.tokens.input);
        session.output_tokens = session.output_tokens.saturating_add(self.tokens.output);
        session.cache_read_tokens = session
            .cache_read_tokens
            .saturating_add(self.tokens.cache_read);
        session.cache_write_tokens = session
            .cache_write_tokens
            .saturating_add(self.tokens.cache_write);
        let model = self.model.as_deref().unwrap_or_default();
        let price = if self.several_calls {
            model_prices::lookup(model)
        } else {
            model_prices::lookup_call(model, &self.tokens)
        };
        let cost = request_cost_micros(self.recorded_micros, price.as_ref(), &self.tokens);
        if let Some(purpose) = &self.purpose {
            let known = &mut session.supporting;
            let purpose = if known.len() < PURPOSES_MAX || known.contains_key(purpose) {
                purpose
            } else {
                UNKNOWN_PURPOSE
            };
            known
                .entry(purpose.to_owned())
                .or_default()
                .merge(&SupportingUsage {
                    requests: 1,
                    tokens,
                    cost_micros: cost.unwrap_or(0),
                    unpriced_tokens: if cost.is_none() { tokens } else { 0 },
                });
        }
        let Some(cost) = cost else {
            session.unpriced_tokens = session.unpriced_tokens.saturating_add(tokens);
            if session.unpriced_models.len() < 8 {
                session.unpriced_models.insert(model.to_owned());
            }
            return;
        };
        session.estimated_cost_micros = session.estimated_cost_micros.saturating_add(cost);
        session.savings_basis.get_or_insert_default().add(
            model,
            &self.tokens,
            cost,
            price,
            self.routine == Some(true),
        );
    }
}

pub struct Usage {
    pub tokens: Option<Tokens>,
    pub cost_micros: Option<u64>,
    pub savings: Option<Savings>,
    /// Some responses have no token counts, so `tokens` is a minimum.
    pub partial_tokens: bool,
    /// Some responses have no price, so `cost_micros` is a minimum.
    pub partial_cost: bool,
    /// Why a total is missing or a minimum.
    pub notes: Vec<String>,
}

impl Usage {
    pub fn tokens_text(&self) -> String {
        text(
            self.tokens.map(|tokens| format_count(tokens.total())),
            self.partial_tokens,
        )
    }

    pub fn cost_text(&self) -> String {
        text(self.cost_micros.map(usd), self.partial_cost)
    }

    pub fn savings_text(&self) -> String {
        let savings = self.savings.as_ref();
        text(
            savings.map(|savings| usd(savings.total_micros)),
            savings.is_some_and(|savings| savings.partial),
        )
    }

    pub fn savings_rows(&self) -> Vec<SavingsRow> {
        self.savings.as_ref().map(Savings::rows).unwrap_or_default()
    }

    pub(crate) fn json(&self) -> Value {
        let tokens = |count: fn(&Tokens) -> u64| self.tokens.as_ref().map(count);
        json!({
            "tokens": tokens(Tokens::total),
            "input_tokens": tokens(|t| t.input),
            "output_tokens": tokens(|t| t.output),
            "cache_read_tokens": tokens(|t| t.cache_read),
            "cache_write_tokens": tokens(|t| t.cache_write),
            "estimated_cost_usd": self.cost_micros.map(usd_number),
            "potential_savings_usd": self.savings.as_ref().map(|s| usd_number(s.total_micros)),
            "potential_savings_parts": self.savings.as_ref().map(Savings::parts_json),
            "tokens_complete": self.tokens.is_some() && !self.partial_tokens,
            "cost_complete": self.cost_micros.is_some() && !self.partial_cost,
            "prices_as_of": model_prices::as_of(),
            "notes": self.notes,
        })
    }
}

/// A `+` marks a minimum.
fn text(value: Option<String>, partial: bool) -> String {
    let suffix = if partial { "+" } else { "" };
    value.map_or_else(|| "unknown".into(), |value| value + suffix)
}

impl SupportingUsage {
    fn json(&self) -> Map<String, Value> {
        let priced = self.tokens > self.unpriced_tokens;
        let mut json = Map::new();
        json.insert("requests".to_owned(), self.requests.into());
        json.insert("tokens".to_owned(), self.tokens.into());
        json.insert(
            "estimated_cost_usd".to_owned(),
            json!(priced.then_some(usd_number(self.cost_micros))),
        );
        json.insert(
            "cost_complete".to_owned(),
            (self.unpriced_tokens == 0).into(),
        );
        json
    }
}

impl ProjectMetrics {
    pub(crate) fn count_call(&mut self, model: Option<&str>, failed: bool) {
        let known = &mut self.call_outcomes;
        let model = model
            .map(model_prices::untagged)
            .filter(|model| known.len() < MODELS_MAX || known.contains_key(*model))
            .unwrap_or(UNKNOWN_MODEL);
        known
            .entry(model.to_owned())
            .or_default()
            .merge(&CallOutcomes {
                calls: 1,
                failed: failed.into(),
            });
    }

    pub(crate) fn count_output(&mut self, tool: ToolClass, characters: u64) {
        self.output_sizes
            .entry(tool.id().unwrap_or("unknown").to_owned())
            .or_default()
            .merge(&OutputSizes {
                outputs: 1,
                characters,
                over_20000_characters: (characters > LARGE_OUTPUT_CHARACTERS).into(),
            });
    }

    /// Null when no plan limit was recorded. That doesn't mean that there is none.
    fn plan_limits_json(&self, by_agent: &BTreeMap<Source, AgentDetail>) -> Value {
        let codex = self
            .plan_limits
            .values()
            .map(|limit| (Source::Codex, limit));
        let others = by_agent.iter().flat_map(|(source, detail)| {
            let limits = detail.plan_limits.iter();
            limits.map(|limit| (*source, limit))
        });
        let limits = codex.chain(others).map(|(source, limit)| {
            let windows = limit.windows.iter().map(|window| {
                json!({
                    "window_minutes": window.window_minutes,
                    "used_percent": window.used_basis_points as f64 / 100.0,
                    "resets_at": window.resets_at,
                })
            });
            json!({
                "agent": source.identity().0,
                "plan": limit.plan,
                "limit": limit.limit,
                "recorded_at": limit.recorded_at,
                "windows": windows.collect::<Vec<_>>(),
            })
        });
        match limits.collect::<Vec<_>>() {
            limits if limits.is_empty() => Value::Null,
            limits => Value::Array(limits),
        }
    }

    /// Null when no output has a known size.
    fn output_sizes_json(&self) -> Value {
        if self.output_sizes.is_empty() {
            return Value::Null;
        }
        let mut total = OutputSizes::default();
        for sizes in self.output_sizes.values() {
            total.merge(sizes);
        }
        let mut json = json!(total);
        json["by_tool"] = json!(self.output_sizes);
        json
    }

    /// Null when no agent recorded how its calls ended, because zero would claim
    /// that none failed.
    fn failed_calls_json(&self) -> Value {
        if self.call_outcomes.is_empty() {
            return Value::Null;
        }
        let mut total = CallOutcomes::default();
        for calls in self.call_outcomes.values() {
            total.merge(calls);
        }
        let mut json = json!(total);
        json["by_model"] = json!(self.call_outcomes);
        json
    }

    /// The part of the usage that wasn't spent on the conversation. Null when the
    /// logs have no such records, because not every agent writes them.
    fn supporting_json(&self) -> Value {
        if self.supporting.is_empty() {
            return Value::Null;
        }
        let mut total = SupportingUsage::default();
        let mut purposes = Map::new();
        for (purpose, usage) in &self.supporting {
            total.merge(usage);
            purposes.insert(purpose.clone(), usage.json().into());
        }
        let mut json = total.json();
        json.insert("by_purpose".to_owned(), purposes.into());
        json.into()
    }

    pub fn usage(&self) -> Usage {
        let tokens = Tokens {
            input: self.input_tokens,
            output: self.output_tokens,
            cache_read: self.cache_read_tokens,
            cache_write: self.cache_write_tokens,
            cache_write_1h: 0,
        };
        let total = tokens.total();
        let tokens = (total > 0).then_some(tokens);
        let cost_micros = (total > self.unpriced_tokens).then_some(self.estimated_cost_micros);
        let partial_tokens = self.sessions_without_usage > 0;
        let partial_cost = partial_tokens || self.unpriced_tokens > 0;
        // Zero savings on a part of the spend says nothing about the rest.
        let savings = cost_micros
            .map(|_| self.cost_savings())
            .filter(|savings| !savings.partial || savings.total_micros > 0);
        let mut notes = Vec::new();
        if tokens.is_none() {
            notes.push(if partial_tokens {
                "These logs have no token counts that Gentrail can read.".into()
            } else {
                "These logs have no model responses.".into()
            });
        } else if partial_tokens {
            notes.push(format!(
                "Token counts are missing in {} of {} {}, so the totals are a minimum.",
                format_count(self.sessions_without_usage.into()),
                format_count(self.sessions.into()),
                if self.sessions == 1 {
                    "session"
                } else {
                    "sessions"
                },
            ));
        }
        if self.unpriced_tokens > 0 {
            let names = short_list(
                self.unpriced_models
                    .iter()
                    .map(|model| match model.as_str() {
                        "" => "an unnamed model",
                        name => name,
                    }),
            );
            notes.push(if cost_micros.is_some() {
                format!(
                    "Spend and savings leave out {} tokens: no list price for {names}.",
                    format_count(self.unpriced_tokens)
                )
            } else {
                format!("No list price for {names}.")
            });
        }
        if cost_micros.is_some() {
            notes.extend(self.savings_note());
        }
        Usage {
            tokens,
            cost_micros,
            savings,
            partial_tokens,
            partial_cost,
            notes,
        }
    }
}

/// `Counts` leaves some totals out of its own serialized form because `connect`
/// uploads that form. Local scan output adds them back.
#[derive(Serialize)]
pub(crate) struct LocalCounts<'a> {
    #[serde(flatten)]
    pub(crate) counts: &'a Counts,
    #[serde(flatten)]
    pub(crate) local: Map<String, Value>,
}

/// The parts of a total. What no part explains is `unknown`, so they always add up.
fn parts(total: u64, known: impl IntoIterator<Item = (Option<&'static str>, u64)>) -> Value {
    let mut parts = Map::new();
    let mut rest = total;
    for (name, count) in known {
        if let Some(name) = name
            && count > 0
        {
            debug_assert!(count <= rest);
            rest = rest.saturating_sub(count);
            parts.insert(name.to_owned(), count.into());
        }
    }
    if rest > 0 {
        parts.insert("unknown".to_owned(), rest.into());
    }
    parts.into()
}

/// The categories of risky actions, the tools they were found in, and the kinds
/// of personal data matches.
pub(crate) fn match_parts(counts: &Counts, diagnostics: &Diagnostics) -> [Value; 3] {
    let risky = counts.potentially_risky_actions;
    // A call can be in more than one category.
    let categorized = diagnostics.risks.iter().sum::<u64>();
    [
        parts(
            risky.max(categorized),
            RiskPattern::ALL.map(|risk| (Some(risk.id()), diagnostics.risks[risk as usize])),
        ),
        parts(
            risky,
            ToolClass::ALL.map(|tool| (tool.id(), diagnostics.risk_tools[tool as usize])),
        ),
        parts(
            counts.potential_pii_outputs,
            diagnostics
                .pii
                .iter()
                .map(|(kind, count)| (Some(kind.id()), *count)),
        ),
    ]
}

fn approvals_json(approvals: &Approvals) -> Value {
    let denied = approvals.denied;
    json!({
        "requests": approvals.requests,
        "denied": denied,
        "denied_by": parts(
            denied,
            Denial::ALL.map(|by| (Some(by.id()), approvals.denials[by as usize])),
        ),
        "denied_tools": parts(
            denied,
            ToolClass::ALL.map(|tool| (tool.id(), approvals.denied_tools[tool as usize])),
        ),
    })
}

/// `Coverage` leaves the agents out of its own serialized form for the same reason.
#[derive(Serialize)]
pub(crate) struct LocalCoverage<'a> {
    #[serde(flatten)]
    pub(crate) totals: &'a Coverage,
    pub(crate) by_agent: Value,
}

impl Report {
    pub(crate) fn local_counts(&self, source: Source, counts: &Counts) -> Map<String, Value> {
        let none = Diagnostics::default();
        let detail = self.by_agent.get(&source);
        let diagnostics = detail.map_or(&none, |detail| &detail.diagnostics);
        let [categories, tools, pii] = match_parts(counts, diagnostics);
        let mut local = Map::new();
        local.insert(
            "repeated_tool_approaches".to_owned(),
            counts.repeated_tool_approaches.into(),
        );
        local.insert("risky_action_categories".to_owned(), categories);
        local.insert("risky_action_tools".to_owned(), tools);
        local.insert("pii_output_categories".to_owned(), pii);
        // Null when none was recorded, because zero would claim that none was denied.
        let approvals = diagnostics.approvals.as_ref().map(approvals_json);
        local.insert("tool_approvals".to_owned(), approvals.into());
        local
    }

    /// The coverage of each scanned agent, with the field names of the totals.
    /// The entries add up to the totals.
    pub(crate) fn coverage_by_agent(&self) -> Value {
        let mut agents: Map<String, Value> = self
            .by_agent
            .iter()
            .map(|(source, detail)| (source.identity().0.to_owned(), json!(detail.coverage)))
            .collect();
        // Custom harnesses count files only. Their other gaps are unknown, so they
        // have no such fields.
        let listed: u32 = self
            .by_agent
            .values()
            .map(|detail| detail.coverage.files)
            .sum();
        let custom = self.coverage.files.saturating_sub(listed);
        if custom > 0 {
            agents.insert("custom".into(), json!({ "files": custom }));
        }
        agents.into()
    }

    fn metrics(&self) -> ProjectMetrics {
        let mut total = ProjectMetrics::default();
        for metrics in self.projects.values() {
            total.merge(metrics);
        }
        total
    }

    pub fn usage(&self) -> Usage {
        let mut usage = self.metrics().usage();
        if self.projects.is_empty() {
            usage.notes = vec!["This report has no project data. Rescan to update it.".into()];
        }
        usage
    }

    pub fn usage_json(&self) -> Value {
        let mut json = self.usage().json();
        let metrics = self.metrics();
        json["supporting_requests"] = metrics.supporting_json();
        json["failed_model_calls"] = metrics.failed_calls_json();
        json["tool_output_sizes"] = metrics.output_sizes_json();
        json["plan_limits"] = metrics.plan_limits_json(&self.by_agent);
        json
    }

    pub fn plain_text(&self, scope: &Scope) -> String {
        self.text(scope, None)
    }

    /// `most_failed` is a line with the name of a tool, for a person to read.
    pub(crate) fn text(&self, scope: &Scope, most_failed: Option<String>) -> String {
        let mut output = format!(
            "gentrail / local scan\n{} — {} · UTC, end exclusive\nScope: {} · last 30 days · source logs read-only\n\n",
            self.window_start.format("%Y-%m-%d"),
            self.window_end_exclusive.format("%Y-%m-%d"),
            scope.name(),
        );
        if self.coverage.bounded.is_some() {
            output.push_str("PARTIAL TOTALS · capacity limits reached. Coverage below.\n\n");
        }
        let total = self.totals();
        let rows: Vec<[String; 7]> = self
            .agents()
            .into_iter()
            .chain([("Total", &total)])
            .map(|(name, counts)| {
                [
                    name.to_owned(),
                    format_count(counts.tasks),
                    format_count(counts.tool_calls),
                    format_count(counts.failed_tool_calls),
                    format_count(counts.retry_loops),
                    format_count(counts.potentially_risky_actions),
                    format_count(counts.potential_pii_outputs),
                ]
            })
            .collect();
        let headers = ["Agent", "Tasks", "Calls", "Failed", "Loops", "Risky", "PII"];
        let mut widths = headers.map(str::len);
        for row in &rows {
            for (width, value) in widths.iter_mut().zip(row) {
                *width = (*width).max(value.len());
            }
        }
        for (index, row) in std::iter::once(headers.map(str::to_owned))
            .chain(rows)
            .enumerate()
        {
            if index == AGENT_COUNT + 1 {
                output.push('\n');
            }
            for (column, (value, width)) in row.iter().zip(widths).enumerate() {
                if column > 0 {
                    output.push_str("  ");
                    output.push_str(&format!("{value:>width$}"));
                } else {
                    output.push_str(&format!("{value:<width$}"));
                }
            }
            output.push('\n');
            if index == 0 {
                output.push_str(&widths.map(|width| "─".repeat(width)).join("  "));
                output.push('\n');
            }
        }
        if let Some(verification) = &self.verification {
            output.push('\n');
            for (index, line) in verification.lines().iter().enumerate() {
                output.push_str(if index == 0 { "" } else { "  " });
                output.push_str(line);
                output.push('\n');
            }
        }
        if !self.projects.is_empty() {
            let usage = self.usage();
            output.push_str("\nTokens & spend: ");
            match usage.tokens {
                None => output.push_str("unknown\n"),
                Some(tokens) => output.push_str(&format!(
                    "{} tokens ({} in · {} out · {} cache read · {} cache write) · spend {}\n",
                    usage.tokens_text(),
                    format_count(tokens.input),
                    format_count(tokens.output),
                    format_count(tokens.cache_read),
                    format_count(tokens.cache_write),
                    usage.cost_text(),
                )),
            }
            for note in &usage.notes {
                output.push_str(&format!("  {note}\n"));
            }
            if usage.cost_micros.is_some() {
                output.push_str(&format!("Potential savings: {}", usage.savings_text()));
                if let Some(savings) = &usage.savings {
                    output.push_str(&format!(
                        " ({}% of the known spend)",
                        savings.recoverable_pct
                    ));
                }
                output.push('\n');
            }
            let rows = usage.savings_rows();
            for row in &rows {
                output.push_str(&format!("  {row}\n"));
            }
            if let Some(line) = most_failed.filter(|_| !rows.is_empty()) {
                output.push_str(&format!("  {line}\n"));
            }
        }

        if total.potentially_risky_actions == 0 && total.potential_pii_outputs == 0 {
            output.push_str("\nSecurity: No security or PII violations detected in this window.\n");
        }

        output.push_str("\nSession friction\n");
        let headers = [
            "Agent",
            "Messages after a failed call",
            "Repeated prompts",
            "Rapid aborts",
            "Tool failure streaks",
        ];
        let rows: Vec<_> = self
            .agents()
            .into_iter()
            .chain([("Total", &total)])
            .map(|(name, counts)| {
                let signals = counts.frustration;
                [
                    name.to_owned(),
                    format_count(signals.correction_turns),
                    format_count(signals.repeated_prompts),
                    format_count(signals.rapid_aborts),
                    format_count(signals.tool_failure_streaks),
                ]
            })
            .collect();
        let mut widths = headers.map(str::len);
        for row in &rows {
            for (width, value) in widths.iter_mut().zip(row) {
                *width = (*width).max(value.len());
            }
        }
        for row in std::iter::once(headers.map(str::to_owned)).chain(rows) {
            for (index, (value, width)) in row.iter().zip(widths).enumerate() {
                if index == 0 {
                    output.push_str(&format!("{value:<width$}"));
                } else {
                    output.push_str(&format!("  {value:>width$}"));
                }
            }
            output.push('\n');
        }
        let coverage = &self.coverage;
        output.push_str(&format!(
            "\nCoverage: {} files · {} missing roots · {} unreadable · {} unsupported files\nRecords: {} invalid · {} unsupported · {} undated\nOutcomes: {} unmatched · {} unknown · {} unresolved\n",
            coverage.files, coverage.missing_roots, coverage.unreadable_entries, coverage.unsupported_files,
            coverage.invalid_records, coverage.unsupported_records, coverage.undated_records,
            coverage.unmatched_tool_results, coverage.unknown_tool_outcomes, coverage.unresolved_tool_calls,
        ));
        if coverage.left_out_calls > 0 {
            output.push_str(&format!(
                "Left out: {} tool calls without an ID or a name, or with too many open\n",
                coverage.left_out_calls
            ));
        }
        if coverage.unattributed_records > 0 {
            output.push_str(&format!(
                "Skipped before project metadata: {} records\n",
                coverage.unattributed_records
            ));
        }
        if let Some(bounds) = &coverage.bounded {
            output.push_str(&format!(
                "Limits: {} oversized records · {} skipped files · traversal limited: {}\n",
                bounds.oversized_records, bounds.skipped_files, bounds.traversal_limited,
            ));
        }
        if !matches!(scope, Scope::User) {
            output.push_str("Antigravity has no repo/dir attribution.\n");
        }
        output
    }
}
