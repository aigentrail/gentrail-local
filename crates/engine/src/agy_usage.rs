//! The calls of the model in a conversation of Antigravity: when they were, from the
//! steps, and their tokens, from a table of their own. An import and a scan share it.

use crate::agy_proto_stream::{AgyModelUsage, StreamStep, StreamTimestamp};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Stands for the ID of a call, which the local store doesn't keep.
fn key(id: &str) -> u64 {
    let digest = Sha256::digest(id.as_bytes());
    u64::from_le_bytes(std::array::from_fn(|index| digest[index]))
}

pub(crate) fn stream_timestamp(ts: &StreamTimestamp) -> Option<DateTime<Utc>> {
    let nanos = u32::try_from(ts.nanos)
        .ok()
        .filter(|nanos| *nanos < 1_000_000_000)?;
    DateTime::<Utc>::from_timestamp(ts.seconds, nanos)
}

/// The time of a step in nanoseconds, if it has one that an import can send.
pub(crate) fn step_ns(step: &StreamStep) -> Option<u64> {
    let created = step.metadata.as_ref()?.created_at.as_ref()?;
    let nanos = stream_timestamp(created)?.timestamp_nanos_opt()?;
    u64::try_from(nanos).ok().filter(|nanos| *nanos > 0)
}

/// What the steps say about one call of a model.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Generation {
    /// The time of its first step.
    pub(crate) at: Option<u64>,
    /// The step with the request before it. Only for an import.
    #[serde(skip)]
    pub(crate) prompt: Option<usize>,
    /// Whether a scan counts a step of it.
    counted: bool,
}

/// The calls of the model that the steps name. The table with the tokens has no
/// times, so an import and a scan both take them from here.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Generations {
    by_id: BTreeMap<u64, Generation>,
    /// Answers that name no call, and whether a scan counts one of them.
    unnamed: usize,
    counts_unnamed: bool,
}

impl Generations {
    pub(crate) fn add(&mut self, step: &StreamStep, counted: bool, prompt: Option<usize>) {
        let id = step.metadata.as_ref().map_or("", |m| &m.generation_id);
        if id.is_empty() {
            let answer = step.kind == 15;
            self.unnamed += usize::from(answer);
            self.counts_unnamed |= answer && counted;
            return;
        }
        let key = key(id);
        let known = self.by_id.entry(key).or_insert_with(|| Generation {
            at: step_ns(step),
            prompt,
            ..Generation::default()
        });
        known.counted |= counted;
    }

    pub(crate) fn get(&self, id: &str) -> Option<Generation> {
        self.by_id.get(&key(id)).copied()
    }

    /// The time of a call. `None` if its first step has none, or no step names it.
    pub(crate) fn at(&self, id: &str) -> Option<DateTime<Utc>> {
        let nanos = i64::try_from(self.get(id)?.at?).ok()?;
        Some(DateTime::from_timestamp_nanos(nanos))
    }

    /// Whether the scan counts something of a call that `rows` has no tokens for.
    pub(crate) fn miss_usage(&self, rows: &UsageRows) -> bool {
        let with_usage: BTreeSet<u64> = rows
            .counted
            .iter()
            .map(|row| key(&row.generation_id))
            .collect();
        let unmatched = rows.counted.iter();
        let unmatched = unmatched.filter(|row| self.get(&row.generation_id).is_none());
        !rows.complete
            || self.counts_unnamed && self.unnamed > unmatched.count()
            || (self.by_id.iter()).any(|(id, known)| known.counted && !with_usage.contains(id))
            || (rows.without_usage.iter())
                .any(|id| self.get(id).is_none_or(|generation| generation.counted))
    }
}

/// One row with the tokens of a call.
pub(crate) struct UsageRow {
    /// Its place among all rows.
    pub(crate) place: usize,
    pub(crate) generation_id: String,
    pub(crate) usage: AgyModelUsage,
}

/// The table with the tokens of the calls.
#[derive(Default)]
pub(crate) struct UsageRows {
    pub(crate) counted: Vec<UsageRow>,
    /// The IDs in the rows without a model or tokens.
    pub(crate) without_usage: Vec<String>,
    /// Whether every row could be read.
    pub(crate) complete: bool,
}
