//! Counts what omp records beside the conversation: the requests that it makes
//! for titles, predictions and so on, and the approvals of tool calls.
//!
//! Only counts, costs, words of a fixed list and tool names leave the computer.
//! Like the failed calls in `call_outcomes`, they go with the next usage record
//! of the same file. What follows the last one waits until the session goes on,
//! so the numbers can be too low, but never too high.
use super::{
    TokenCounts,
    fast_jsonl::{FastLine, FastUsage},
};
use gentrail_core::{
    agent::{Agent, Denial},
    findings::plain_name,
    model_prices,
    usage::{Tokens, request_cost_micros, supporting_purpose},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

/// The purposes that omp is known to write. Any other text is sent as `other`,
/// because an extension can write its own.
const PURPOSES: [&str; 36] = [
    "annotate-summary",
    "auto-graph",
    "auto-parallel",
    "auto-prewalk",
    "auto-thinking",
    "btw",
    "cache-warm",
    "completion",
    "composer-prediction",
    "discarded-turn",
    "edit-repair",
    "find",
    "image-describe",
    "image-gen",
    "image-question",
    "job-caption",
    "job-widget",
    "judge",
    "judge_batch",
    "magic-edit",
    "mcp-namespace-hint",
    "memory",
    "memory-relevance",
    "precise-prediction",
    "recap",
    "skill-description",
    "speech-rewrite",
    "step-summary",
    "task-completion-probe",
    "task-label",
    "title",
    "title-drift",
    "title-fork",
    "ttsr",
    "unexpected-stop",
    "web-search",
];

/// The server takes no more purposes or tools than this from one usage record,
/// and no larger amount, which is $1 million.
const NAMES_MAX: usize = 32;
const AMOUNT_MAX: u64 = 1_000_000_000_000;

/// The ID and time of a request. Every record of the request has both.
type Request = (String, u64);
type Counts<const N: usize> = BTreeMap<String, [u64; N]>;

#[derive(Default)]
pub(super) struct SideCounts {
    /// Requests and approvals since the last usage record.
    requests: Vec<SideRequest>,
    approvals: Counts<2>,
    /// Every request of the file so far. A record can repeat one.
    seen: HashSet<Request>,
    /// When omp copied the start of this file from another session. The counts of
    /// the copied records belong to that session.
    copied_before: u64,
}

struct SideRequest {
    request: Option<Request>,
    purpose: &'static str,
    cost_micros: Option<u64>,
}

#[derive(Deserialize)]
struct Approval {
    approved: bool,
    #[serde(rename = "toolName")]
    tool: String,
    #[serde(default)]
    reason: Option<String>,
}

impl SideCounts {
    /// Counts the record and returns what its usage record says about the
    /// requests and approvals before it: nothing if there were none, because an
    /// older omp doesn't record them. Call this for every record of the file, so
    /// that the counts don't change with the dates of the import.
    pub fn observe(&mut self, agent: Agent, record: &FastLine<'_>, at_ns: u64) -> Vec<Value> {
        if agent != Agent::Omp {
            return Vec::new();
        }
        if record.parent_session().is_some() {
            // Without a time, nothing tells the copies from the session's own.
            self.copied_before = record.timestamp_ns(u64::MAX);
        }
        let id = record.id.as_deref().filter(|id| !id.is_empty());
        let request = id.map(|id| (id.to_owned(), at_ns));
        if let Some(message) = &record.message {
            // A usage record can repeat an answer, which is no extra request.
            if let Some(answer) = request {
                self.requests
                    .retain(|side| side.request.as_ref() != Some(&answer));
                self.seen.insert(answer);
            }
            let tokens = message.usage.as_ref().and_then(|u| u.counts().total());
            if tokens > Some(0) && !record.model_of(message).is_empty() {
                return self.report();
            }
        } else if record.timestamp_ns(0) >= self.copied_before {
            if let Some(usage) = record.supporting_usage() {
                self.count_request(record, &usage, request);
            }
            self.count_approval(record);
        }
        Vec::new()
    }

    fn count_request(&mut self, record: &FastLine<'_>, usage: &FastUsage, id: Option<Request>) {
        let tokens = Tokens::from(usage.counts());
        // A request that failed before the first token costs nothing.
        if tokens.total() == 0 || id.as_ref().is_some_and(|id| !self.seen.insert(id.clone())) {
            return;
        }
        let purpose = record
            .purpose
            .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
        let purpose = supporting_purpose(purpose.as_deref());
        let recorded = usage.cost.map_or(0, |usd| (usd * 1e6).round() as u64);
        let price = model_prices::lookup(record.model.as_deref().unwrap_or_default());
        self.requests.push(SideRequest {
            request: id,
            purpose: PURPOSES
                .into_iter()
                .find(|known| *known == purpose)
                .unwrap_or("other"),
            cost_micros: request_cost_micros(recorded, price.as_ref(), &tokens),
        });
    }

    fn count_approval(&mut self, record: &FastLine<'_>) {
        if record.kind.as_deref() == Some("custom")
            && let Some(kind) = record.custom_type
            && kind.get() == r#""tool_approval_resolved""#
            && let Some(data) = record.data
            && let Ok(approval) = serde_json::from_str::<Approval>(data.get())
        {
            let reason = approval.reason.as_deref().unwrap_or_default();
            let unanswered =
                !approval.approved && Denial::from_reason(reason) == Some(Denial::NoInteractiveUi);
            let tool = plain_name(&approval.tool);
            add(&mut self.approvals, &tool, [1, unanswered.into()]);
        }
    }

    fn report(&mut self) -> Vec<Value> {
        let mut purposes = Counts::<3>::new();
        for side in self.requests.drain(..) {
            let cost = side.cost_micros.unwrap_or(0);
            let unpriced = side.cost_micros.is_none().into();
            add(&mut purposes, side.purpose, [1, cost, unpriced]);
        }
        let tools = std::mem::take(&mut self.approvals);
        if purposes.is_empty() && tools.is_empty() {
            return Vec::new();
        }
        // The server only reads complete reports, so an empty list is sent too.
        let mut attrs = lists(
            "gentrail.usage.supporting",
            "purposes",
            ["requests", "cost_micros", "unpriced"],
            &purposes,
        );
        attrs.extend(lists(
            "gentrail.approvals",
            "tools",
            ["requests", "denied_no_ui"],
            &tools,
        ));
        attrs
    }
}

/// What has no name or no place any more is left out.
fn add<const N: usize>(counts: &mut Counts<N>, name: &str, more: [u64; N]) {
    if !name.is_empty() && (counts.len() < NAMES_MAX || counts.contains_key(name)) {
        let totals = counts.entry(name.to_owned()).or_insert([0; N]);
        for (total, more) in totals.iter_mut().zip(more) {
            *total = total.saturating_add(more).min(AMOUNT_MAX);
        }
    }
}

/// One list of names and one of numbers for each key, all in the same order.
fn lists<const N: usize>(
    prefix: &str,
    names: &str,
    keys: [&str; N],
    counts: &Counts<N>,
) -> Vec<Value> {
    let list = |key: &str, values: Vec<Value>| json!({ "key": format!("{prefix}.{key}"), "value": { "arrayValue": { "values": values } } });
    let text = |name: &String| json!({ "stringValue": name });
    let mut attrs = vec![list(names, counts.keys().map(text).collect())];
    attrs.extend(keys.iter().enumerate().map(|(index, key)| {
        let number = |totals: &[u64; N]| json!({ "intValue": totals[index].to_string() });
        list(key, counts.values().map(number).collect())
    }));
    attrs
}

impl From<TokenCounts> for Tokens {
    fn from(counts: TokenCounts) -> Self {
        let known = |count: Option<i64>| count.unwrap_or(0).max(0) as u64;
        Self {
            input: known(counts.input),
            output: known(counts.output),
            cache_read: known(counts.cache_read),
            cache_write: known(counts.cache_write_5m) + known(counts.cache_write_1h),
            cache_write_1h: known(counts.cache_write_1h),
        }
    }
}
