//! Redacted session event and incremental counter snapshot value types.
use crate::about::Subject;
use crate::agent::Diagnostics;
use crate::frustration::FrustrationSignals;
use crate::report::Counts;
use crate::taxonomy::Pattern;
use chrono::{DateTime, Utc};
use serde::Serialize;

pub(crate) const EVENTS_MAX: usize = 200_000;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct CoreCounts {
    pub tasks: u64,
    pub tool_calls: u64,
    pub failed_tool_calls: u64,
    pub retry_loops: u64,
    pub potentially_risky_actions: u64,
    pub potential_pii_outputs: u64,
    pub frustration: FrustrationSignals,
}

impl CoreCounts {
    pub(crate) fn from_counts(counts: &Counts) -> Self {
        Self {
            tasks: counts.tasks,
            tool_calls: counts.tool_calls,
            failed_tool_calls: counts.failed_tool_calls,
            retry_loops: counts.retry_loops,
            potentially_risky_actions: counts.potentially_risky_actions,
            potential_pii_outputs: counts.potential_pii_outputs,
            frustration: counts.frustration,
        }
    }

    pub(crate) fn apply_to(&self, counts: &mut Counts) {
        counts.tasks = self.tasks;
        counts.tool_calls = self.tool_calls;
        counts.failed_tool_calls = self.failed_tool_calls;
        counts.retry_loops = self.retry_loops;
        counts.potentially_risky_actions = self.potentially_risky_actions;
        counts.potential_pii_outputs = self.potential_pii_outputs;
        counts.frustration = self.frustration;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub timestamp: DateTime<Utc>,
    pub counts: Counts,
    #[serde(skip)]
    pub(crate) diagnostics: Diagnostics,
    #[serde(skip)]
    pub(crate) patterns: Vec<Pattern>,
    #[serde(skip)]
    pub(crate) subjects: Vec<Subject>,
}

impl Event {
    pub(crate) fn delta(timestamp: DateTime<Utc>, before: &Counts, after: &Counts) -> Self {
        Self {
            timestamp,
            diagnostics: Default::default(),
            patterns: Vec::new(),
            subjects: Vec::new(),
            counts: Counts {
                tasks: after.tasks - before.tasks,
                tool_calls: after.tool_calls - before.tool_calls,
                failed_tool_calls: after.failed_tool_calls - before.failed_tool_calls,
                retry_loops: after.retry_loops - before.retry_loops,
                potentially_risky_actions: after.potentially_risky_actions
                    - before.potentially_risky_actions,
                potential_pii_outputs: after.potential_pii_outputs - before.potential_pii_outputs,
                frustration: FrustrationSignals {
                    correction_turns: after.frustration.correction_turns
                        - before.frustration.correction_turns,
                    repeated_prompts: after.frustration.repeated_prompts
                        - before.frustration.repeated_prompts,
                    rapid_aborts: after.frustration.rapid_aborts - before.frustration.rapid_aborts,
                    tool_failure_streaks: after.frustration.tool_failure_streaks
                        - before.frustration.tool_failure_streaks,
                },
                ..Counts::default()
            },
        }
    }
}
