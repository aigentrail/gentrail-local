//! Where the spend could be lower, and how each amount was worked out.
//!
//! The parts have a fixed order. Each one applies its rate only to the spend that
//! the parts before it leave over, so the net amounts add up to the total exactly
//! and never exceed the spend.
use crate::model_prices::{self, ModelPrice};
use crate::report::{ProjectMetrics, format_count};
use crate::usage::{Tokens, cents, dollars, short_list, usd, usd_number};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Routine turns are compared with the list price of this model.
const CHEAPER_MODEL: &str = "claude-sonnet-5-6";
/// The models that it can stand in for. The other frontier models have no cheaper
/// model of the same vendor here, so their turns are left out.
const COMPARED_FAMILY: &str = "claude-opus-";
const MODELS_MAX: usize = 8;

fn is_frontier_model(name: &str) -> bool {
    name.contains("opus")
        || name.contains("o1")
        || name.contains("o3-pro")
        || name.contains("gpt-5-pro")
        || name.contains("ultra")
}

fn turns_text(count: u64) -> String {
    let unit = if count == 1 { "turn" } else { "turns" };
    format!("{} {unit}", format_count(count))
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
/// [`CHEAPER_MODEL`].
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
    /// Adds a response that costs `cost` micro-dollars.
    pub(crate) fn add(
        &mut self,
        model: &str,
        tokens: &Tokens,
        cost: u64,
        price: Option<ModelPrice>,
        routine: bool,
    ) {
        let mut response = Self::default();
        if let Some(price) = price {
            response.cache_read_tokens = tokens.cache_read;
            response.cache_write_tokens = tokens.cache_write;
            // The cost that the agent recorded can be below the list price.
            response.cache_write_premium_micros =
                price.cache_write_premium_micros(tokens).min(cost);
        } else {
            response.cache_write_tokens_left_out = tokens.cache_write;
        }
        let name = model_prices::normalize(model);
        if routine && is_frontier_model(&name) {
            let cheaper = model_prices::lookup(CHEAPER_MODEL)
                .filter(|_| name.starts_with(COMPARED_FAMILY))
                .map(|price| price.cost_micros(tokens));
            match cheaper {
                None => response.routine_turns_left_out = 1,
                Some(cheaper) if cheaper < cost => {
                    response.routine = RoutineTurns {
                        turns: 1,
                        models: BTreeSet::from([name]),
                        tokens: *tokens,
                        cost_micros: cost,
                        cache_write_premium_micros: response.cache_write_premium_micros,
                    };
                }
                Some(_) => {}
            }
        }
        self.merge(&response);
    }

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
            if self.routine.models.len() < MODELS_MAX {
                self.routine.models.insert(model.clone());
            }
        }
    }
}

/// A part of a whole. Amounts are multiplied in integers, so no rounding adds up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rate {
    part: u64,
    whole: u64,
}

impl Rate {
    fn new(part: u64, whole: u64) -> Self {
        Self {
            part: part.min(whole),
            whole,
        }
    }

    /// This part of the amount, rounded to a micro-dollar. Never more than the amount.
    fn of(self, micros: u64) -> u64 {
        let whole = u128::from(self.whole);
        let share = (u128::from(micros) * u128::from(self.part) + whole / 2)
            .checked_div(whole)
            .unwrap_or(0);
        u64::try_from(share).unwrap_or(micros).min(micros)
    }

    /// `None` when there is no usage that it could apply to.
    fn as_f64(self) -> Option<f64> {
        (self.whole > 0).then(|| self.part as f64 / self.whole as f64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Amounts {
    /// What the eligible usage cost.
    pub(crate) eligible: u64,
    /// How much of `eligible` the parts before this one already count.
    pub(crate) already_counted: u64,
    rate: Rate,
}

impl Amounts {
    pub(crate) fn before_overlap(self) -> u64 {
        self.rate.of(self.eligible)
    }

    pub(crate) fn net(self) -> u64 {
        self.rate.of(self.eligible - self.already_counted)
    }

    pub(crate) fn overlap(self) -> u64 {
        self.before_overlap() - self.net()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    CacheWrites,
    RoutineTurns,
    FailedToolCalls,
}

impl Kind {
    fn id(self) -> &'static str {
        match self {
            Self::CacheWrites => "cache_writes",
            Self::RoutineTurns => "routine_turns",
            Self::FailedToolCalls => "failed_tool_calls",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::CacheWrites => "Unused cache writes",
            Self::RoutineTurns => "Simple reads",
            Self::FailedToolCalls => "Failed tool calls",
        }
    }

    /// `medium` means that the logs show which usage it is, and only the result of
    /// the change is assumed. `low` means that the usage itself is a share of a total.
    fn confidence(self) -> &'static str {
        match self {
            Self::RoutineTurns => "medium",
            Self::CacheWrites | Self::FailedToolCalls => "low",
        }
    }

    fn assumption(self) -> &'static str {
        match self {
            Self::CacheWrites => {
                "A cache write pays off when its tokens are read twice. The other writes could have been cache reads. The eligible cost is what all writes cost beyond reading the same tokens."
            }
            Self::RoutineTurns => {
                "Turns that only read or search work as well on the cheaper model, with the same tokens at its list price."
            }
            Self::FailedToolCalls => {
                "Every tool call costs the same share of the spend, and the failed ones could have been avoided."
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Part {
    kind: Kind,
    /// The counts behind the amounts, by their JSON names.
    usage: Value,
    /// The cheaper model and what the same usage costs there.
    compared_with: Option<Value>,
    /// `None` when the usage that this part looks for has no price.
    pub(crate) amounts: Option<Amounts>,
    /// Counts and models for people.
    detail: String,
}

/// The estimate and its parts, in the order in which they are worked out.
#[derive(Clone, Debug, PartialEq)]
pub struct Savings {
    pub total_micros: u64,
    /// The share of the known spend, rounded down.
    pub recoverable_pct: u64,
    /// Some usage has no price, so the total is a minimum.
    pub partial: bool,
    pub(crate) parts: [Part; 3],
}

/// One part of the estimate for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavingsRow {
    pub net: String,
    pub label: &'static str,
    /// The rate, the cost it applies to, the overlap and the confidence.
    pub how: String,
}

impl std::fmt::Display for SavingsRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:>8}  {:<19}  {}", self.net, self.label, self.how)
    }
}

impl Savings {
    /// A row for each part, or none without savings. The amounts add up to the total
    /// as [`usd`] shows it: each running sum is rounded to a cent, not each amount.
    pub fn rows(&self) -> Vec<SavingsRow> {
        if self.total_micros == 0 {
            return Vec::new();
        }
        let mut sum = 0_u64;
        let row = |part: &Part| {
            let label = part.kind.label();
            let Some(amounts) = part.amounts else {
                return SavingsRow {
                    net: "unknown".into(),
                    label,
                    how: "some usage has no price or token count".into(),
                };
            };
            let net = amounts.net();
            let before = cents(sum);
            sum = sum.saturating_add(net);
            let share = cents(sum) - before;
            // A small amount must not read as free, here and in the total.
            let small = net > 0 && (share == 0 || self.total_micros < 10_000);
            let Some(rate) = amounts.rate.as_f64().filter(|_| amounts.eligible > 0) else {
                return SavingsRow {
                    net: dollars(share),
                    label,
                    how: "none found".into(),
                };
            };
            let mut how = format!("{:.1}% of {}", rate * 100.0, usd(amounts.eligible));
            if amounts.overlap() > 0 {
                how.push_str(&format!(", minus {} counted above", usd(amounts.overlap())));
            }
            how.push_str(&format!(" · {} confidence", part.kind.confidence()));
            if !part.detail.is_empty() {
                how.push_str(&format!(" · {}", part.detail));
            }
            SavingsRow {
                net: if small { usd(1) } else { dollars(share) },
                label,
                how,
            }
        };
        self.parts.iter().map(row).collect()
    }

    pub(crate) fn parts_json(&self) -> Value {
        let parts = self.parts.iter().map(|part| {
            let amount = |of: fn(Amounts) -> u64| part.amounts.map(of).map(usd_number);
            let mut json = json!({
                "id": part.kind.id(),
                "eligible_usage": part.usage,
                "eligible_cost_usd": amount(|a| a.eligible),
                "rate": part.amounts.and_then(|a| a.rate.as_f64()),
                "assumption": part.kind.assumption(),
                "before_overlap_usd": amount(Amounts::before_overlap),
                "already_counted_usd": amount(|a| a.already_counted),
                "overlap_usd": amount(Amounts::overlap),
                "net_usd": amount(Amounts::net),
                "confidence": part.kind.confidence(),
            });
            if let Some(cheaper) = &part.compared_with {
                json["compared_with"] = cheaper.clone();
            }
            json
        });
        parts.collect()
    }
}

impl ProjectMetrics {
    /// Estimates what fewer unused cache writes, a cheaper model for simple reads and
    /// fewer failed tool calls would save.
    pub fn cost_savings(&self) -> Savings {
        let spend = self.estimated_cost_micros;
        let none = SavingsBasis::default();
        let basis = self.savings_basis.as_ref().unwrap_or(&none);
        let mut total = 0_u64;
        let mut amounts = |eligible: u64, already_counted: u64, rate: Rate| {
            let eligible = eligible.min(spend);
            // The spend outside of `eligible` can only hold so much of the total. For
            // the whole spend this is all that the parts before it count.
            let at_least = total.saturating_sub(spend - eligible);
            let amounts = Amounts {
                eligible,
                already_counted: already_counted.max(at_least).min(eligible),
                rate,
            };
            total = total.saturating_add(amounts.net());
            amounts
        };

        // The writes beyond half of the reads, as a share of the writes.
        let writes = basis.cache_write_tokens.saturating_mul(2);
        let unused = Rate::new(writes.saturating_sub(basis.cache_read_tokens), writes);
        let cache = amounts(basis.cache_write_premium_micros, 0, unused);

        let routine = &basis.routine;
        let price = model_prices::lookup(CHEAPER_MODEL);
        let cheaper = price.map(|price| price.cost_micros(&routine.tokens));
        let less = routine
            .cost_micros
            .saturating_sub(cheaper.unwrap_or(routine.cost_micros));
        let turns = amounts(
            routine.cost_micros,
            unused.of(routine.cache_write_premium_micros),
            Rate::new(less, routine.cost_micros),
        );

        let failed = self.failed_tool_calls.min(self.tool_calls);
        let calls = amounts(spend, 0, Rate::new(failed, self.tool_calls));
        debug_assert!(total <= spend);

        let unpriced = self.savings_basis.is_none()
            || self.unpriced_tokens > 0
            || self.sessions_without_usage > 0;
        // Finding nothing says nothing about the usage that was left out.
        let known = |amounts: Amounts, left_out: u64| {
            Some(amounts).filter(|a| a.before_overlap() > 0 || (left_out == 0 && !unpriced))
        };
        let parts = [
            Part {
                kind: Kind::CacheWrites,
                usage: json!({
                    "cache_write_tokens": basis.cache_write_tokens,
                    "cache_read_tokens": basis.cache_read_tokens,
                    "left_out_cache_write_tokens": basis.cache_write_tokens_left_out,
                }),
                compared_with: None,
                amounts: known(cache, basis.cache_write_tokens_left_out),
                detail: String::new(),
            },
            Part {
                kind: Kind::RoutineTurns,
                usage: json!({
                    "turns": routine.turns,
                    "models": routine.models,
                    "input_tokens": routine.tokens.input,
                    "output_tokens": routine.tokens.output,
                    "cache_read_tokens": routine.tokens.cache_read,
                    "cache_write_tokens": routine.tokens.cache_write,
                    "cache_write_1h_tokens": routine.tokens.cache_write_1h,
                    "cache_write_extra_cost_usd": usd_number(routine.cache_write_premium_micros),
                    "left_out_turns": basis.routine_turns_left_out,
                }),
                compared_with: price.filter(|_| routine.turns > 0).map(|price| {
                    json!({
                        "model": CHEAPER_MODEL,
                        "cost_usd": cheaper.map(usd_number),
                        "usd_per_million_tokens": {
                            "input": price.input,
                            "output": price.output,
                            "cache_read": price.cache_read,
                            "cache_write": price.cache_write,
                        },
                    })
                }),
                amounts: known(turns, basis.routine_turns_left_out),
                detail: format!(
                    "{}, {} → {CHEAPER_MODEL}",
                    turns_text(routine.turns),
                    short_list(routine.models.iter().map(String::as_str)),
                ),
            },
            Part {
                kind: Kind::FailedToolCalls,
                usage: json!({
                    "failed_tool_calls": failed,
                    "tool_calls": self.tool_calls,
                }),
                compared_with: None,
                amounts: Some(calls),
                detail: format!(
                    "{} of {} calls",
                    format_count(failed),
                    format_count(self.tool_calls)
                ),
            },
        ];
        let pct = (u128::from(total) * 100).checked_div(u128::from(spend));
        Savings {
            total_micros: total,
            recoverable_pct: pct.and_then(|pct| u64::try_from(pct).ok()).unwrap_or(0),
            partial: unpriced
                || basis.cache_write_tokens_left_out > 0
                || basis.routine_turns_left_out > 0,
            parts,
        }
    }

    /// Why the savings leave out a part of the spend.
    pub(crate) fn savings_note(&self) -> Option<String> {
        let Some(basis) = &self.savings_basis else {
            return Some("This report can't explain its savings. Rescan to update it.".into());
        };
        let mut left_out = Vec::new();
        if basis.cache_write_tokens_left_out > 0 {
            left_out.push(format!(
                "{} cache write tokens",
                format_count(basis.cache_write_tokens_left_out)
            ));
        }
        if basis.routine_turns_left_out > 0 {
            left_out.push(format!(
                "{} of simple reads",
                turns_text(basis.routine_turns_left_out)
            ));
        }
        (!left_out.is_empty()).then(|| {
            format!(
                "Savings leave out {}: no list price to compare with.",
                left_out.join(" and ")
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression: Two parts of a report that an older version saved read as nothing to save.
    #[test]
    fn a_report_of_an_older_version_has_unknown_parts() -> serde_json::Result<()> {
        let mut saved = json!(ProjectMetrics {
            sessions: 1,
            tool_calls: 4,
            failed_tool_calls: 1,
            input_tokens: 1000,
            estimated_cost_micros: 8_000_000,
            ..ProjectMetrics::default()
        });
        if let Some(fields) = saved.as_object_mut() {
            fields.remove("savings_basis");
            fields.insert("cache_write_premium_micros".into(), json!(1_000_000));
        }
        let usage = serde_json::from_value::<ProjectMetrics>(saved)?.usage();
        assert_eq!(usage.savings_text(), "$2.00+");
        let nets: Vec<_> = usage.savings_rows().into_iter().map(|r| r.net).collect();
        assert_eq!(nets, ["unknown", "unknown", "$2.00"]);
        assert!(usage.notes[0].contains("Rescan"));
        Ok(())
    }
}
