//! Leaf token, savings-basis, and currency formatting types shared across pricing, usage, and reports.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A model that the log leaves out, or one of too many.
pub(crate) const UNKNOWN_MODEL: &str = "unknown";
pub(crate) const SAVINGS_MODELS_MAX: usize = 8;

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

/// The usage that the estimate starts from. All of it is a part of the spend.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavingsBasis {
    /// Cache tokens of responses with a list price.
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    /// What these cache writes cost beyond reading the same tokens from the cache.
    pub cache_write_premium_micros: u64,
    /// Cache writes with a recorded cost but no list price.
    pub cache_write_tokens_left_out: u64,
    pub routine: RoutineTurns,
    /// Routine turns on a frontier model that has no cheaper model to compare with.
    pub routine_turns_left_out: u64,
}

/// Turns on a frontier model that only read or search and would cost less on
/// a cheaper model.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutineTurns {
    pub turns: u64,
    pub models: BTreeSet<String>,
    pub tokens: Tokens,
    pub cost_micros: u64,
    /// The part of `SavingsBasis::cache_write_premium_micros` in these turns.
    pub cache_write_premium_micros: u64,
}

impl SavingsBasis {
    pub(crate) fn merge(&mut self, other: &Self) {
        for (total, more) in [
            (&mut self.cache_read_tokens, other.cache_read_tokens),
            (&mut self.cache_write_tokens, other.cache_write_tokens),
            (
                &mut self.cache_write_premium_micros,
                other.cache_write_premium_micros,
            ),
            (
                &mut self.cache_write_tokens_left_out,
                other.cache_write_tokens_left_out,
            ),
            (
                &mut self.routine_turns_left_out,
                other.routine_turns_left_out,
            ),
            (&mut self.routine.turns, other.routine.turns),
            (&mut self.routine.cost_micros, other.routine.cost_micros),
            (
                &mut self.routine.cache_write_premium_micros,
                other.routine.cache_write_premium_micros,
            ),
        ] {
            *total = total.saturating_add(more);
        }
        self.routine.tokens = self
            .routine
            .tokens
            .combine(other.routine.tokens, u64::saturating_add);
        for model in &other.routine.models {
            if self.routine.models.len() < SAVINGS_MODELS_MAX {
                self.routine.models.insert(model.clone());
            }
        }
    }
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
