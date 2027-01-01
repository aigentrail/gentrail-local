use crate::agent::ToolApprovals;
use crate::frustration::FrustrationSignals;
pub(crate) use crate::source::serialize_timestamp;
pub use crate::source::{AGENT_COUNT, LimitWindow, PlanLimit, Source, format_count};
use crate::taxonomy::{AgentRepeats, What};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

const LIMITS_MAX: usize = 16;

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStats {
    pub calls: u64,
    pub failures: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSample {
    pub category: String,
    pub tool: String,
    pub snippet: String,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMetrics {
    pub sessions: u32,
    pub tool_calls: u64,
    pub failed_tool_calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    pub estimated_cost_micros: u64,
    /// Tokens of responses without a recorded cost or a list price. The estimated
    /// cost leaves them out.
    #[serde(default)]
    pub unpriced_tokens: u64,
    #[serde(default)]
    pub unpriced_models: std::collections::BTreeSet<String>,
    /// Sessions that miss the token counts of at least one response.
    #[serde(default)]
    pub sessions_without_usage: u32,
    /// What the savings estimate needs. `None` before the first response with a cost,
    /// and in a report that an older version saved.
    #[serde(default)]
    pub savings_basis: Option<crate::tokens::SavingsBasis>,
    pub duration_ms: u64,
    /// The time between records, without pauses over 30 minutes.
    #[serde(default)]
    pub active_ms: u64,
    pub sub_agents: u32,
    pub models: std::collections::BTreeSet<String>,
    /// Requests beside the conversation, by the purpose that omp recorded. The
    /// totals above include them.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub supporting: std::collections::BTreeMap<String, SupportingUsage>,
    /// How the model calls ended, by model, for agents that record it. The totals
    /// above leave out calls that failed before the first token.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub call_outcomes: std::collections::BTreeMap<String, CallOutcomes>,
    /// Sizes of the tool outputs with a known size, by `ToolClass::id`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub output_sizes: std::collections::BTreeMap<String, OutputSizes>,
    /// The newest state of each plan limit that Codex recorded, by its limit ID.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub plan_limits: std::collections::BTreeMap<String, PlanLimit>,
    /// Times of the first and last record that these totals include.
    #[serde(default)]
    pub span: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// The same for the calls of the model, if they are in a table of their own. The
    /// time of the file can stand for theirs, so they don't make a session longer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_span: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// What each session file in these totals edited and tested. `merge` leaves
    /// it out, so only the totals of one file hold it, and `Facts` reads it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<crate::verification::Timeline>,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportingUsage {
    pub requests: u64,
    pub tokens: u64,
    pub cost_micros: u64,
    /// Tokens of requests without a recorded cost or a list price.
    pub unpriced_tokens: u64,
}

impl SupportingUsage {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.tokens = self.tokens.saturating_add(other.tokens);
        self.cost_micros = self.cost_micros.saturating_add(other.cost_micros);
        self.unpriced_tokens = self.unpriced_tokens.saturating_add(other.unpriced_tokens);
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallOutcomes {
    pub calls: u64,
    pub failed: u64,
}

impl CallOutcomes {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.calls = self.calls.saturating_add(other.calls);
        self.failed = self.failed.saturating_add(other.failed);
    }
}

/// An output with more characters than this counts as large.
pub const LARGE_OUTPUT_CHARACTERS: u64 = 20_000;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSizes {
    pub outputs: u64,
    pub characters: u64,
    pub over_20000_characters: u64,
}

impl OutputSizes {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.outputs = self.outputs.saturating_add(other.outputs);
        self.characters = self.characters.saturating_add(other.characters);
        self.over_20000_characters = self
            .over_20000_characters
            .saturating_add(other.over_20000_characters);
    }
}

pub(crate) type Projects = std::collections::BTreeMap<String, ProjectMetrics>;

/// The calls by tool in one session file, with the time of its first event.
pub(crate) type SessionTools = (Source, Option<DateTime<Utc>>, BTreeMap<String, ToolStats>);

/// What the findings need and the report's totals lose: which agent it was, and
/// each session on its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub(crate) agents: BTreeMap<Source, ProjectMetrics>,
    pub(crate) sessions: Vec<Session>,
    /// The approvals by tool in each session, with the time of its first event.
    pub(crate) approvals: Vec<(Source, DateTime<Utc>, BTreeMap<String, ToolApprovals>)>,
    pub(crate) tools: Vec<SessionTools>,
    /// What each session file edited and tested.
    pub(crate) checks: Vec<(Source, crate::verification::Timeline)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) agent: Source,
    pub(crate) project: String,
    pub(crate) first: Option<DateTime<Utc>>,
    pub(crate) date: Option<NaiveDate>,
    /// `None` when any part of the session has no known cost.
    pub(crate) cost_micros: Option<u64>,
    pub(crate) calls: BTreeMap<String, CallOutcomes>,
    pub(crate) supporting: BTreeMap<String, SupportingUsage>,
    pub(crate) models: BTreeSet<String>,
    pub(crate) active_ms: u64,
    /// The place of this file in [`Facts::checks`].
    pub(crate) check: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCalls {
    pub agent: Source,
    pub calls: u64,
    pub failed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurposeSpend {
    pub agent: Source,
    #[serde(flatten)]
    pub usage: SupportingUsage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDenials {
    pub agent: Source,
    pub requests: u64,
    pub denied: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRow {
    pub agent: Source,
    pub project: String,
    pub date: Option<NaiveDate>,
    pub cost_micros: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Problem {
    FailingModel {
        model: String,
        agents: Vec<ModelCalls>,
        /// The calls of all other models. `None` when there was no other one.
        others: Option<CallOutcomes>,
    },
    /// The tool with the most failed calls. As on Home, the calls of all agents
    /// count together.
    FailingTool {
        tool: String,
        agents: Vec<ModelCalls>,
        /// The calls of all other tools. `None` when there was no other one.
        others: Option<CallOutcomes>,
    },
    BackgroundSpend {
        purpose: String,
        agents: Vec<PurposeSpend>,
    },
    ApprovalDeadEnd {
        tool: String,
        agents: Vec<ToolDenials>,
    },
    SessionCosts {
        priced: u64,
        unknown: u64,
        total_micros: u64,
        top_sessions: u64,
        top_micros: u64,
        /// The most expensive of the top sessions.
        sessions: Vec<SessionRow>,
    },
    /// Work that was done again in the same session.
    Repeated {
        what: What,
        /// The agent type or the file. Empty for a search.
        name: String,
        /// Empty for a delegation.
        project: String,
        agents: Vec<AgentRepeats>,
    },
}

impl ProjectMetrics {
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
    pub fn merge(&mut self, other: &Self) {
        self.sessions = self.sessions.saturating_add(other.sessions);
        self.tool_calls = self.tool_calls.saturating_add(other.tool_calls);
        self.failed_tool_calls = self
            .failed_tool_calls
            .saturating_add(other.failed_tool_calls);
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
        self.estimated_cost_micros = self
            .estimated_cost_micros
            .saturating_add(other.estimated_cost_micros);
        self.unpriced_tokens = self.unpriced_tokens.saturating_add(other.unpriced_tokens);
        self.unpriced_models
            .extend(other.unpriced_models.iter().cloned());
        self.sessions_without_usage = self
            .sessions_without_usage
            .saturating_add(other.sessions_without_usage);
        if let Some(basis) = &other.savings_basis {
            self.savings_basis.get_or_insert_default().merge(basis);
        }
        self.duration_ms = self.duration_ms.saturating_add(other.duration_ms);
        self.active_ms = self.active_ms.saturating_add(other.active_ms);
        self.sub_agents = self.sub_agents.saturating_add(other.sub_agents);
        self.models.extend(other.models.iter().cloned());
        for (purpose, usage) in &other.supporting {
            self.supporting
                .entry(purpose.clone())
                .or_default()
                .merge(usage);
        }
        for (model, calls) in &other.call_outcomes {
            self.call_outcomes
                .entry(model.clone())
                .or_default()
                .merge(calls);
        }
        for (tool, sizes) in &other.output_sizes {
            self.output_sizes
                .entry(tool.clone())
                .or_default()
                .merge(sizes);
        }
        for limit in other.plan_limits.values() {
            self.record_limit(limit.clone());
        }
        self.span = join_spans(self.span, other.span);
        self.usage_span = join_spans(self.usage_span, other.usage_span);
    }

    /// Adds a model to the names. A comparison of costs needs all of them. The limit
    /// is only there for broken files.
    pub(crate) fn add_model(&mut self, model: &str) {
        if self.models.len() < 1_000 {
            let name = crate::model_prices::untagged(model);
            self.models.insert(name.to_owned());
        }
    }
}

type Span = Option<(DateTime<Utc>, DateTime<Utc>)>;

pub(crate) fn join_spans(a: Span, b: Span) -> Span {
    match (a, b) {
        (Some(a), Some(b)) => Some((a.0.min(b.0), a.1.max(b.1))),
        (a, b) => a.or(b),
    }
}

pub(crate) const SAMPLED_EVIDENCE_MAX: usize = 12;
pub(crate) const ERROR_SIGNATURE_MAX: usize = 256;
pub(crate) const RECURRING_PROMPTS_MAX: usize = 256;

#[derive(Clone, Default, Debug, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub frustration: FrustrationSignals,
    pub tasks: u64,
    pub tool_calls: u64,
    pub failed_tool_calls: u64,
    pub retry_loops: u64,
    pub potentially_risky_actions: u64,
    pub potential_pii_outputs: u64,
    #[serde(skip)]
    pub tool_stats: std::collections::BTreeMap<String, ToolStats>,
    #[serde(skip)]
    pub failure_categories: std::collections::BTreeMap<String, u64>,
    #[serde(skip)]
    pub internal_advisor_messages: u64,
    #[serde(skip)]
    pub turns_with_errors: u64,
    #[serde(skip)]
    pub turns_with_three_plus_errors: u64,
    #[serde(skip)]
    pub turns_with_fifty_plus_calls: u64,
    #[serde(skip)]
    pub repeated_tool_approaches: u64,
    #[serde(skip)]
    pub sampled_evidence: Vec<EvidenceSample>,
    #[serde(skip)]
    pub tool_call_pii_inputs: u64,
    #[serde(skip)]
    pub combined_pii_signals: u64,
    #[serde(skip)]
    pub error_signatures: std::collections::BTreeMap<(String, String), u64>,
    #[serde(skip)]
    pub recurring_prompts: std::collections::BTreeMap<String, u32>,
}

impl PartialEq for Counts {
    fn eq(&self, other: &Self) -> bool {
        self.frustration == other.frustration
            && self.tasks == other.tasks
            && self.tool_calls == other.tool_calls
            && self.failed_tool_calls == other.failed_tool_calls
            && self.retry_loops == other.retry_loops
            && self.potentially_risky_actions == other.potentially_risky_actions
            && self.potential_pii_outputs == other.potential_pii_outputs
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCoverage {
    pub roots: u32,
    pub files: u32,
    pub unsupported: u32,
    #[serde(default)]
    pub outside_scope: u32,
    pub unreadable: u32,
    pub skipped_records: u64,
    #[serde(default)]
    pub invalid_records: u64,
    #[serde(default)]
    pub unsupported_records: u64,
    #[serde(default)]
    pub undated_records: u64,
    #[serde(default)]
    pub unattributed_records: u64,
    #[serde(default)]
    pub outside_window: u32,
    pub unknown: u64,
    pub unmatched: u64,
    pub unresolved: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left_out_calls: u64,
    pub limited: bool,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub by_source: std::collections::BTreeMap<Source, SourceCoverage>,
    pub files: u32,
    pub missing_roots: u32,
    pub unreadable_entries: u32,
    pub unsupported_files: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub outside_scope_files: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unattributed_records: u64,
    pub invalid_records: u64,
    pub unsupported_records: u64,
    pub undated_records: u64,
    pub unmatched_tool_results: u64,
    pub unknown_tool_outcomes: u64,
    pub unresolved_tool_calls: u64,
    /// Calls that the totals leave out: without an ID or a name, or with too many
    /// others open.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left_out_calls: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounded: Option<ScanBounds>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanBounds {
    pub oversized_records: u64,
    pub skipped_files: u32,
    pub traversal_limited: bool,
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

impl Coverage {
    pub fn has_read_gaps(&self) -> bool {
        self.bounded.is_some()
            || self.unreadable_entries > 0
            || self.unsupported_files > 0
            || self.unattributed_records > 0
            || self.invalid_records > 0
            || self.unsupported_records > 0
            || self.undated_records > 0
            || self.left_out_calls > 0
    }

    pub fn uncertain(&self) -> bool {
        self.by_source.values().any(|source| source.roots == 0)
            || self.has_read_gaps()
            || self.unmatched_tool_results > 0
            || self.unknown_tool_outcomes > 0
            || self.unresolved_tool_calls > 0
    }

    pub(crate) fn bound(&mut self) -> &mut ScanBounds {
        self.bounded.get_or_insert_default()
    }
}

#[derive(Clone, Debug, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    #[serde(serialize_with = "serialize_timestamp")]
    pub window_start: DateTime<Utc>,
    #[serde(serialize_with = "serialize_timestamp")]
    pub window_end_exclusive: DateTime<Utc>,
    pub claude: Counts,
    pub codex: Counts,
    pub pi: Counts,
    pub omp: Counts,
    pub agy: Counts,
    pub coverage: Coverage,
    #[serde(skip)]
    pub diagnostics: crate::agent::Diagnostics,
    #[serde(skip)]
    pub projects: Projects,
    /// The parts of the shared totals that belong to each scanned agent. An agent
    /// that the scan left out has no entry. Only local scan output shows it.
    #[serde(skip)]
    pub by_agent: std::collections::BTreeMap<Source, AgentDetail>,
    /// What `problems` is built from. Only a scan with local history fills it.
    #[serde(skip)]
    pub facts: Facts,
    /// Problems that name a model, a purpose, a tool or a project. Only local
    /// output shows them.
    #[serde(skip)]
    pub problems: Vec<Problem>,
    /// Sessions with edits, by whether a test passed after the last one. Only a
    /// scan with local history fills it, and only local output shows it.
    #[serde(skip)]
    pub verification: Option<crate::verification::Summary>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct AgentDetail {
    pub coverage: Coverage,
    pub diagnostics: crate::agent::Diagnostics,
    /// What the Claude Code status line kept, or omp in its database. Their session
    /// files have no limits.
    pub plan_limits: Vec<PlanLimit>,
}

impl PartialEq for Report {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.window_start == other.window_start
            && self.window_end_exclusive == other.window_end_exclusive
            && self.claude == other.claude
            && self.codex == other.codex
            && self.pi == other.pi
            && self.omp == other.omp
            && self.agy == other.agy
            && self.coverage == other.coverage
            && self.diagnostics == other.diagnostics
    }
}

pub(crate) fn merge_coverage(target: &mut Coverage, value: &Coverage) {
    target.files += value.files;
    target.missing_roots += value.missing_roots;
    target.unreadable_entries += value.unreadable_entries;
    target.unsupported_files += value.unsupported_files;
    target.outside_scope_files += value.outside_scope_files;
    target.unattributed_records += value.unattributed_records;
    target.invalid_records += value.invalid_records;
    target.unsupported_records += value.unsupported_records;
    target.undated_records += value.undated_records;
    target.unmatched_tool_results += value.unmatched_tool_results;
    target.unknown_tool_outcomes += value.unknown_tool_outcomes;
    target.unresolved_tool_calls += value.unresolved_tool_calls;
    target.left_out_calls += value.left_out_calls;
    if let Some(bounds) = &value.bounded {
        let target = target.bound();
        target.oversized_records += bounds.oversized_records;
        target.skipped_files += bounds.skipped_files;
        target.traversal_limited |= bounds.traversal_limited;
    }
}

impl Counts {
    pub(crate) fn merge_enrichments(&mut self, other: &Self) {
        for (tool, stats) in &other.tool_stats {
            let entry = self.tool_stats.entry(tool.clone()).or_default();
            entry.calls += stats.calls;
            entry.failures += stats.failures;
        }
        for (category, count) in &other.failure_categories {
            *self.failure_categories.entry(category.clone()).or_default() += count;
        }
        self.internal_advisor_messages += other.internal_advisor_messages;
        self.turns_with_errors += other.turns_with_errors;
        self.turns_with_three_plus_errors += other.turns_with_three_plus_errors;
        self.turns_with_fifty_plus_calls += other.turns_with_fifty_plus_calls;
        self.repeated_tool_approaches += other.repeated_tool_approaches;
        for sample in &other.sampled_evidence {
            if self.sampled_evidence.len() >= SAMPLED_EVIDENCE_MAX {
                break;
            }
            self.sampled_evidence.push(sample.clone());
        }
        self.tool_call_pii_inputs += other.tool_call_pii_inputs;
        self.combined_pii_signals += other.combined_pii_signals;
        for (key, count) in &other.error_signatures {
            *self.error_signatures.entry(key.clone()).or_default() += count;
        }
        trim_top_u64(&mut self.error_signatures, ERROR_SIGNATURE_MAX);
        for (prompt, sessions) in &other.recurring_prompts {
            *self.recurring_prompts.entry(prompt.clone()).or_default() += sessions;
        }
        trim_top_u32(&mut self.recurring_prompts, RECURRING_PROMPTS_MAX);
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.frustration.merge(&other.frustration);
        self.tasks += other.tasks;
        self.tool_calls += other.tool_calls;
        self.failed_tool_calls += other.failed_tool_calls;
        self.retry_loops += other.retry_loops;
        self.potentially_risky_actions += other.potentially_risky_actions;
        self.potential_pii_outputs += other.potential_pii_outputs;
        self.merge_enrichments(other);
    }
}

fn trim_top_u64<K: Ord>(map: &mut std::collections::BTreeMap<K, u64>, limit: usize) {
    if map.len() <= limit {
        return;
    }
    let mut entries: Vec<_> = std::mem::take(map).into_iter().collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.1));
    entries.truncate(limit);
    *map = entries.into_iter().collect();
}

fn trim_top_u32<K: Ord>(map: &mut std::collections::BTreeMap<K, u32>, limit: usize) {
    if map.len() <= limit {
        return;
    }
    let mut entries: Vec<_> = std::mem::take(map).into_iter().collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.1));
    entries.truncate(limit);
    *map = entries.into_iter().collect();
}

impl Report {
    /// Whether a record of this time is in the report window.
    pub(crate) fn covers(&self, at: DateTime<Utc>) -> bool {
        self.window_start <= at && at < self.window_end_exclusive
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.claude.merge(&other.claude);
        self.codex.merge(&other.codex);
        self.pi.merge(&other.pi);
        self.omp.merge(&other.omp);
        self.agy.merge(&other.agy);
        merge_coverage(&mut self.coverage, &other.coverage);
        self.diagnostics.merge(other.diagnostics.clone());
        self.merge_projects(&other.projects);
    }

    pub(crate) fn merge_projects(&mut self, projects: &Projects) {
        for (project, metrics) in projects {
            self.projects
                .entry(project.clone())
                .or_default()
                .merge(metrics);
        }
    }

    pub fn hydrate_evidence(&mut self, fresh: &Self) {
        for (dst, src) in [
            (&mut self.claude, &fresh.claude),
            (&mut self.codex, &fresh.codex),
            (&mut self.pi, &fresh.pi),
            (&mut self.omp, &fresh.omp),
            (&mut self.agy, &fresh.agy),
        ] {
            dst.error_signatures = src.error_signatures.clone();
            dst.recurring_prompts = src.recurring_prompts.clone();
            dst.sampled_evidence = src.sampled_evidence.clone();
        }
    }
    pub fn sources(&self) -> [(Source, &Counts); AGENT_COUNT] {
        [
            (Source::Claude, &self.claude),
            (Source::Codex, &self.codex),
            (Source::Pi, &self.pi),
            (Source::Omp, &self.omp),
            (Source::Agy, &self.agy),
        ]
    }

    pub(crate) fn agents(&self) -> [(&'static str, &Counts); AGENT_COUNT] {
        self.sources()
            .map(|(source, counts)| (source.identity().1, counts))
    }

    pub fn totals(&self) -> Counts {
        self.agents()
            .iter()
            .fold(Counts::default(), |mut total, (_, counts)| {
                total.merge(counts);
                total
            })
    }

    /// The tool with the most failed calls, for the savings from failed calls.
    pub fn most_failed_tool(&self) -> Option<String> {
        let total = self.totals();
        let (name, stats) = total
            .tool_stats
            .iter()
            .filter(|(_, stats)| stats.failures > 0)
            .max_by_key(|(name, stats)| (stats.failures, std::cmp::Reverse(*name)))?;
        Some(format!(
            "Most failed tool calls: `{}`, {} of {}",
            crate::source::plain_name(name),
            format_count(stats.failures),
            format_count(total.failed_tool_calls)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::{Response, Tokens, cents};

    fn draw_metrics(tc: &hegel::TestCase) -> ProjectMetrics {
        use hegel::generators as gs;
        let mut metrics = ProjectMetrics {
            tool_calls: tc.draw(gs::integers::<u64>().max_value(100)),
            failed_tool_calls: tc.draw(gs::integers::<u64>().max_value(100)),
            sessions_without_usage: u32::from(tc.draw(gs::booleans())),
            ..ProjectMetrics::default()
        };
        for _ in 0..tc.draw(gs::integers::<usize>().max_value(6)) {
            let tokens = || tc.draw(gs::integers::<u64>().max_value(1_000_000));
            let tokens = Tokens {
                input: tokens(),
                output: tokens(),
                cache_read: tokens(),
                cache_write: tokens(),
                cache_write_1h: tokens(),
            };
            let model = tc.draw(gs::sampled_from(vec![
                "claude-opus-5-6",
                "us.anthropic.claude-opus-4-8",
                "claude-sonnet-4-6",
                "claude-haiku-5-5",
                "gpt-5-pro",
                "acme-coder-9",
            ]));
            // Most agents record no cost. A recorded one can be below the list price.
            let recorded = tc.draw(gs::booleans());
            let response = Response {
                model: Some(model.into()),
                tokens,
                recorded_micros: u64::from(recorded)
                    * tc.draw(gs::integers::<u64>().max_value(50_000_000)),
                routine: Some(tc.draw(gs::booleans())),
                ..Response::default()
            };
            response.add_to(&mut metrics);
        }
        metrics
    }

    fn assert_savings_add_up(metrics: &ProjectMetrics) {
        let spend = metrics.estimated_cost_micros;
        let savings = metrics.cost_savings();
        assert!(savings.total_micros <= spend);
        assert!(savings.recoverable_pct <= 100);
        let mut sum = 0;
        for amounts in savings.parts.iter().filter_map(|part| part.amounts) {
            assert!(amounts.eligible <= spend && amounts.already_counted <= amounts.eligible);
            assert_eq!(
                amounts.net() + amounts.overlap(),
                amounts.before_overlap(),
                "{amounts:?}"
            );
            assert!(amounts.net() <= spend - sum);
            sum += amounts.net();
        }
        assert_eq!(sum, savings.total_micros);
        // Failed calls are spread over the whole spend, so they overlap all of the rest.
        let [cache, routine, failed] = &savings.parts;
        let before = [cache, routine].map(|part| part.amounts.map_or(0, |a| a.net()));
        assert_eq!(
            failed.amounts.map(|a| a.already_counted),
            Some(before.iter().sum())
        );
        // The amounts that people see add up too.
        let shown = savings.rows().into_iter().filter_map(|row| {
            let digits = row.net.strip_prefix('$')?.replace('.', "");
            digits.parse::<u64>().ok()
        });
        let total = if sum < 10_000 { 0 } else { cents(sum) };
        assert_eq!(shown.sum::<u64>(), total);
    }

    #[hegel::test]
    fn cost_savings_bounds_and_combined_pii_signals(tc: hegel::TestCase) {
        let [mut one, other] = [draw_metrics(&tc), draw_metrics(&tc)];
        for metrics in [&one, &other] {
            assert_savings_add_up(metrics);
            // Only the cache writes in the same turns overlap with the first part.
            let savings = metrics.cost_savings();
            let [cache, routine, _] = &savings.parts;
            if let (Some(cache), Some(routine), Some(basis)) =
                (cache.amounts, routine.amounts, &metrics.savings_basis)
            {
                assert!(routine.already_counted <= basis.routine.cache_write_premium_micros);
                assert!(routine.already_counted <= cache.net());
            }
        }
        let mut reversed = other.clone();
        reversed.merge(&one);
        one.merge(&other);
        assert_savings_add_up(&one);
        assert_eq!(one.cost_savings(), reversed.cost_savings());
        // Saved numbers that don't fit together must not break the limit.
        one.estimated_cost_micros /= 1 + tc.draw(hegel::generators::integers::<u64>().max_value(9));
        assert_savings_add_up(&one);
        assert!(crate::pii::has_combined_signal(
            "Order #4821 shipped to postcode SW1A 1AA"
        ));
        assert!(!crate::pii::has_combined_signal("Order #4821 shipped"));
        assert!(!crate::pii::has_combined_signal("postcode SW1A 1AA"));
    }
}
