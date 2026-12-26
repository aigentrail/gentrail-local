//! Counts failed model calls for the usage records of one session file.
//!
//! Most calls that fail record no tokens, so they have no usage record of their
//! own. Neither do omp's supporting requests, such as those for titles. A
//! separate record would look like usage to an older server. So the next usage
//! record of the file reports them, apart from its own call. A call after the
//! last usage record waits until the session goes on.
use super::{
    attr_int,
    fast_jsonl::{FastLine, FastMessage},
};
use gentrail_core::agent::Agent;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

/// The server takes no more models than this from one usage record.
const MODELS_MAX: usize = 32;

/// The ID and time of a request. Every record of the request has both.
type Request = (String, u64);

#[derive(Default)]
pub(super) struct CallOutcomes {
    /// Calls without their own usage record since the last one.
    waiting: Vec<Call>,
    /// Calls of the conversation, which a supporting request can repeat.
    answers: HashSet<Request>,
}

struct Call {
    request: Option<Request>,
    model: String,
    failed: bool,
}

/// Agents whose history says how each model call ended.
fn supports(agent: Agent) -> bool {
    matches!(agent, Agent::Pi | Agent::Omp)
}

impl CallOutcomes {
    /// Counts the record and returns what its usage record says about failed
    /// calls: nothing if the history doesn't tell, because zero would claim that
    /// none failed. Call this for every record of the file. A usage record would
    /// otherwise change with the dates of the import.
    pub fn observe(&mut self, agent: Agent, record: &FastLine<'_>, at_ns: u64) -> Vec<Value> {
        if !supports(agent) {
            return Vec::new();
        }
        let id = record.id.as_deref().filter(|id| !id.is_empty());
        let request = id.map(|id| (id.to_owned(), at_ns));
        if let Some(message) = &record.message {
            return self.answer(record.model_of(message), message, request);
        }
        if let Some(usage) = record.supporting_usage()
            && let Some(tokens) = usage.counts().total()
            && let Some(reason) = record.stop_reason
            && let Ok(reason) = serde_json::from_str::<String>(reason.get())
            && !request.as_ref().is_some_and(|r| self.answers.contains(r))
        {
            let model = record.model.as_deref().unwrap_or_default().trim();
            self.wait(model, &reason, tokens, request);
        }
        Vec::new()
    }

    fn answer(
        &mut self,
        model: &str,
        message: &FastMessage<'_>,
        request: Option<Request>,
    ) -> Vec<Value> {
        let Some(reason) = message.stop_reason.as_deref() else {
            return Vec::new();
        };
        if model.is_empty() || message.role.as_deref() != Some("assistant") {
            return Vec::new();
        }
        if let Some(request) = &request {
            self.waiting
                .retain(|call| call.request.as_ref() != Some(request));
            self.answers.insert(request.clone());
        }
        let tokens = message
            .usage
            .as_ref()
            .map_or(Some(0), |usage| usage.counts().total());
        match tokens {
            Some(1..) => self.report(reason == "error"),
            Some(tokens) => {
                self.wait(model, reason, tokens, request);
                Vec::new()
            }
            None => Vec::new(),
        }
    }

    fn wait(&mut self, model: &str, reason: &str, tokens: i64, request: Option<Request>) {
        // The user stopped it before the first token.
        if model.is_empty() || (tokens == 0 && reason == "aborted") {
            return;
        }
        self.waiting.push(Call {
            request,
            model: model.to_owned(),
            failed: reason == "error",
        });
    }

    /// What the usage record of a call says about it and the calls that waited.
    fn report(&mut self, failed: bool) -> Vec<Value> {
        let mut attrs = vec![attr_int("gentrail.usage.failed_calls", i64::from(failed))];
        let mut models = BTreeMap::<String, (i64, i64)>::new();
        for call in self.waiting.drain(..) {
            if models.len() < MODELS_MAX || models.contains_key(&call.model) {
                let (count, failed) = models.entry(call.model).or_default();
                *count += 1;
                *failed += i64::from(call.failed);
            }
        }
        if !models.is_empty() {
            let list = |key: &str, value: fn((&String, &(i64, i64))) -> Value| {
                let values: Vec<_> = models.iter().map(value).collect();
                json!({ "key": key, "value": { "arrayValue": { "values": values } } })
            };
            attrs.extend([
                list(
                    "gentrail.usage.tokenless.models",
                    |(model, _)| json!({ "stringValue": model }),
                ),
                list(
                    "gentrail.usage.tokenless.calls",
                    |(_, (count, _))| json!({ "intValue": count.to_string() }),
                ),
                list(
                    "gentrail.usage.tokenless.failed",
                    |(_, (_, failed))| json!({ "intValue": failed.to_string() }),
                ),
            ]);
        }
        attrs
    }
}
