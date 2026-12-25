//! Counts failed model calls for the usage records of one session file.
//!
//! Most calls that fail record no tokens, so they have no usage record of their
//! own. A separate record would look like usage to an older server. So the next
//! usage record of the file reports them, apart from its own call. A call after
//! the last usage record waits until the session goes on.
use super::{attr_int, fast_jsonl::FastMessage};
use gentrail_core::agent::Agent;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Calls without tokens since the last usage record, by model.
#[derive(Default)]
pub(super) struct CallOutcomes(BTreeMap<String, Calls>);

#[derive(Default)]
struct Calls {
    count: i64,
    failed: i64,
}

/// Agents whose history says how each model call ended.
fn supports(agent: Agent) -> bool {
    matches!(agent, Agent::Pi | Agent::Omp)
}

impl CallOutcomes {
    /// Counts the message and returns what its usage record says about failed
    /// calls: nothing if the history doesn't tell, because zero would claim that
    /// none failed. Call this for every message of the file. A record would
    /// otherwise change with the dates of the import.
    pub fn observe(&mut self, agent: Agent, model: &str, message: &FastMessage<'_>) -> Vec<Value> {
        let Some(reason) = message.stop_reason.as_deref().filter(|_| supports(agent)) else {
            return Vec::new();
        };
        if model.is_empty() || message.role.as_deref() != Some("assistant") {
            return Vec::new();
        }
        let failed = i64::from(reason == "error");
        let tokens = message
            .usage
            .as_ref()
            .map_or(Some(0), |usage| usage.counts().total());
        match tokens {
            Some(1..) => {}
            // The user stopped it before the first token.
            Some(0) if reason == "aborted" => return Vec::new(),
            Some(0) => {
                let calls = self.0.entry(model.to_owned()).or_default();
                calls.count += 1;
                calls.failed += failed;
                return Vec::new();
            }
            _ => return Vec::new(),
        }
        let mut attrs = vec![attr_int("gentrail.usage.failed_calls", failed)];
        let earlier = std::mem::take(&mut self.0);
        if !earlier.is_empty() {
            let list = |key: &str, value: fn(&String, &Calls) -> Value| {
                let values: Vec<_> = earlier.iter().map(|(m, calls)| value(m, calls)).collect();
                json!({ "key": key, "value": { "arrayValue": { "values": values } } })
            };
            attrs.extend([
                list(
                    "gentrail.usage.tokenless.models",
                    |model, _| json!({ "stringValue": model }),
                ),
                list(
                    "gentrail.usage.tokenless.calls",
                    |_, calls| json!({ "intValue": calls.count.to_string() }),
                ),
                list(
                    "gentrail.usage.tokenless.failed",
                    |_, calls| json!({ "intValue": calls.failed.to_string() }),
                ),
            ]);
        }
        attrs
    }
}
