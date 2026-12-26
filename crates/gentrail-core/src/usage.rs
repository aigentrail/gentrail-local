//! Token and spend totals. Every page and the JSON output read them here. A total
//! that the logs don't support is `None` with a reason, never zero.
use crate::agent::{Approvals, Denial, Diagnostics, RiskPattern, ToolClass};
use crate::model_prices::{self, ModelPrice};
use crate::report::{
    CallOutcomes, Counts, Coverage, LARGE_OUTPUT_CHARACTERS, OutputSizes, PlanLimit,
    ProjectMetrics, Report, Source, SupportingUsage, format_count,
};
use crate::savings::{Savings, SavingsRow};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::btree_map::Entry;

/// Token counts of one or more model responses. `cache_write_1h` is a part of
/// `cache_write`. The other counts don't overlap.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cache_write_1h: u64,
}

impl Tokens {
    pub fn total(&self) -> u64 {
        self.input
            .saturating_add(self.output)
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_write)
    }

    pub(crate) fn combine(self, other: Self, with: fn(u64, u64) -> u64) -> Self {
        Self {
            input: with(self.input, other.input),
            output: with(self.output, other.output),
            cache_read: with(self.cache_read, other.cache_read),
            cache_write: with(self.cache_write, other.cache_write),
            cache_write_1h: with(self.cache_write_1h, other.cache_write_1h),
        }
    }
}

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
}

/// A model that the log leaves out, or one of too many.
pub(crate) const UNKNOWN_MODEL: &str = "unknown";
const MODELS_MAX: usize = 32;
const LIMITS_MAX: usize = 16;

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
        let price = model_prices::lookup(model);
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

/// A small amount must not read as free.
pub fn usd(micros: u64) -> String {
    if (1..10_000).contains(&micros) {
        "<$0.01".into()
    } else {
        dollars(cents(micros))
    }
}

/// Half a cent rounds up.
pub(crate) fn cents(micros: u64) -> u64 {
    micros.saturating_add(5_000) / 10_000
}

pub(crate) fn dollars(cents: u64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// An amount for JSON output, which doesn't round it.
pub(crate) fn usd_number(micros: u64) -> f64 {
    micros as f64 / 1_000_000.0
}

/// The first two names and how many more there are.
pub(crate) fn short_list<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    let mut names: Vec<_> = names.into_iter().collect();
    let more = names.split_off(names.len().min(2)).len();
    let mut names = names.join(", ");
    if more > 0 {
        names.push_str(&format!(" and {more} more"));
    }
    names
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

    /// Limits are a state and not a sum, so only the newest record counts.
    pub(crate) fn record_limit(&mut self, limit: PlanLimit) {
        let id = limit.limit.clone().unwrap_or_default();
        let known = self.plan_limits.len();
        match self.plan_limits.entry(id) {
            Entry::Occupied(mut newest) if limit.recorded_at >= newest.get().recorded_at => {
                newest.insert(limit);
            }
            Entry::Vacant(free) if known < LIMITS_MAX => {
                free.insert(limit);
            }
            _ => {}
        }
    }

    /// Null when no plan limit was recorded. That doesn't mean that there is none.
    fn plan_limits_json(&self, claude: Option<&PlanLimit>) -> Value {
        if self.plan_limits.is_empty() && claude.is_none() {
            return Value::Null;
        }
        let codex = self
            .plan_limits
            .values()
            .map(|limit| (Source::Codex, limit));
        let claude = claude.map(|limit| (Source::Claude, limit));
        let limits = codex.chain(claude).map(|(source, limit)| {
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
        Value::Array(limits.collect())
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
struct LocalCounts<'a> {
    #[serde(flatten)]
    counts: &'a Counts,
    #[serde(flatten)]
    local: Map<String, Value>,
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
fn match_parts(counts: &Counts, diagnostics: &Diagnostics) -> [Value; 3] {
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
struct LocalCoverage<'a> {
    #[serde(flatten)]
    totals: &'a Coverage,
    by_agent: Value,
}

impl Report {
    fn local_counts(&self, source: Source, counts: &Counts) -> Map<String, Value> {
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
    fn coverage_by_agent(&self) -> Value {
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
        let claude = self.by_agent.get(&Source::Claude);
        json["plan_limits"] =
            metrics.plan_limits_json(claude.and_then(|detail| detail.plan_limit.as_ref()));
        json
    }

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
