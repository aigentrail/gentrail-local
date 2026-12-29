//! The numbers from before and after a change, and what they can say.
//!
//! They never say that the change is the reason. Whatever can't be compared is
//! unknown with a reason, and never 0.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "comparison_tests.rs"]
mod tests;

use crate::report::format_count;
use crate::usage::usd;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// The numbers after a change show from this day, without a verdict.
const EARLY_DAYS: i64 = 7;
/// From this day the two windows are as long as each other and are compared.
pub(crate) const COMPARE_DAYS: i64 = 30;
/// A difference below this part of the earlier value is no clear change.
const DIFFERENCE_MIN: f64 = 0.1;
/// The two-sided 5% limit of the normal distribution.
const SEPARATED_MIN: f64 = 1.96;

/// What is counted before and after a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Measure {
    /// Sessions with a match of a suggestion.
    Matches,
    /// Failed calls of one model or one tool.
    FailingModel,
    /// Cost of one purpose, for each day on which a session started.
    BackgroundSpend,
    /// Requests for one tool that nobody could answer.
    ApprovalDeadEnd,
    /// Median cost of a session.
    SessionCosts,
}

impl Measure {
    /// Fewer than this in a window say nothing.
    fn minimum(self) -> u64 {
        match self {
            Self::Matches | Self::ApprovalDeadEnd => 10,
            Self::FailingModel => 50,
            Self::BackgroundSpend => 7,
            Self::SessionCosts => 20,
        }
    }

    fn units(self, count: u64) -> String {
        let (one, many) = match self {
            Self::Matches => ("session", "sessions"),
            Self::FailingModel => ("call", "calls"),
            Self::BackgroundSpend => ("active day", "active days"),
            Self::ApprovalDeadEnd => ("request", "requests"),
            Self::SessionCosts => ("session with a known cost", "sessions with a known cost"),
        };
        match count {
            0 => format!("no {many}"),
            1 => format!("1 {one}"),
            _ => format!("{} {many}", format_count(count)),
        }
    }

    /// What follows the values of both windows.
    fn value_unit(self) -> &'static str {
        match self {
            Self::Matches => "of sessions",
            Self::FailingModel => "of calls failed",
            Self::BackgroundSpend => "per active day",
            Self::ApprovalDeadEnd => "of requests denied",
            Self::SessionCosts => "per session (median)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Collecting,
    /// Numbers without a verdict.
    Early,
    Ready,
    Unknown,
}

/// Why there is no comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    Under30Days,
    /// No scan has looked at the time after the change.
    NotScanned,
    IncompleteScan,
    /// The scan before the change kept no complete numbers.
    NoBaseline,
    /// An older version counted the numbers from before the change in another way.
    CountedDifferently,
    TooFewBefore,
    TooFewAfter,
    CostUnknown,
    PriceChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trend {
    Lower,
    Higher,
    NoClearChange,
}

/// `usd` shows less than a cent for nothing. Here nothing was counted.
pub(crate) fn cost(micros: u64) -> String {
    if micros == 0 {
        "$0".into()
    } else {
        usd(micros)
    }
}

/// The numbers of one window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub start: DateTime<Utc>,
    /// Exclusive.
    pub end: DateTime<Utc>,
    /// The part of `of` that counts, or micro-dollars.
    pub amount: u64,
    pub of: u64,
    /// Sessions left out because their cost is unknown.
    pub unknown: u64,
    /// The part of the spend in the most expensive tenth of the sessions.
    pub top_percent: Option<u64>,
    /// Whether the costs of Antigravity are known. Older versions didn't read them.
    #[serde(default)]
    pub(crate) reads_antigravity: bool,
    /// The list prices behind the amount, by model. A model without one that left a
    /// session out has an empty price.
    pub(crate) prices: BTreeMap<String, String>,
    /// Whether `prices` has those models. Older versions only counted the sessions
    /// that were left out.
    #[serde(default)]
    pub(crate) names_unpriced: bool,
    /// Values for the rank test, each with how often it was seen.
    samples: BTreeMap<u64, u64>,
}

impl Window {
    pub(crate) fn new(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        Self {
            start,
            end,
            amount: 0,
            of: 0,
            unknown: 0,
            top_percent: None,
            reads_antigravity: true,
            prices: BTreeMap::new(),
            names_unpriced: true,
            samples: BTreeMap::new(),
        }
    }

    /// Adds what one session had. A session without any of it says nothing.
    pub(crate) fn add_share(&mut self, part: u64, of: u64) {
        if let Some(share) = part.saturating_mul(1_000_000).checked_div(of) {
            self.amount += part;
            self.of += of;
            *self.samples.entry(share).or_default() += 1;
        }
    }

    /// Adds the cost of one day or session.
    pub(crate) fn add_cost(&mut self, micros: u64) {
        self.amount = self.amount.saturating_add(micros);
        self.of += 1;
        *self.samples.entry(micros).or_default() += 1;
    }

    /// Turns the total into the median, and keeps the share of the top tenth.
    pub(crate) fn use_median(&mut self) {
        let costs: Vec<u64> = self
            .samples
            .iter()
            .flat_map(|(&cost, &count)| std::iter::repeat_n(cost, count as usize))
            .collect();
        let count = costs.len();
        if count > 0 {
            let top: u64 = costs[count - count.div_ceil(10)..].iter().sum();
            self.top_percent = top
                .saturating_mul(100)
                .saturating_add(self.amount / 2)
                .checked_div(self.amount);
            self.amount = costs[count / 2].midpoint(costs[(count - 1) / 2]);
        }
    }

    pub(crate) fn sessions(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        matched: u32,
        sessions: u32,
    ) -> Self {
        let (matched, sessions) = (u64::from(matched), u64::from(sessions));
        Self {
            amount: matched,
            of: sessions,
            samples: BTreeMap::from([(0, sessions.saturating_sub(matched)), (1, matched)]),
            ..Self::new(start, end)
        }
    }

    fn value(&self, measure: Measure) -> f64 {
        match measure {
            Measure::SessionCosts => self.amount as f64,
            _ => self.amount as f64 / self.of.max(1) as f64,
        }
    }

    fn value_text(&self, measure: Measure) -> String {
        let value = self.value(measure);
        match measure {
            Measure::BackgroundSpend | Measure::SessionCosts => cost(value.round() as u64),
            _ => format!("{:.0}%", value * 100.),
        }
    }

    fn text(&self, measure: Measure) -> String {
        if self.of == 0 {
            return measure.units(0);
        }
        let (amount, of) = (format_count(self.amount), measure.units(self.of));
        match measure {
            Measure::Matches => format!("{amount} of {of} had a match"),
            Measure::FailingModel => format!("{amount} of {of} failed"),
            Measure::BackgroundSpend => format!("{} on {of}", cost(self.amount)),
            Measure::ApprovalDeadEnd => format!("{amount} of {of} denied"),
            Measure::SessionCosts => {
                let mut text = format!("median {} in {of}", cost(self.amount));
                if let Some(top) = self.top_percent {
                    text.push_str(&format!(", the top 10% made {top}% of the spend"));
                }
                if self.unknown > 0 {
                    text.push_str(&format!(", {} left out", format_count(self.unknown)));
                }
                text
            }
        }
    }
}

/// One change that a person made, with what was seen before and after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    pub measure: Measure,
    /// When the person made the change.
    pub started: DateTime<Utc>,
    /// The end of the last scan.
    pub end: DateTime<Utc>,
    pub state: State,
    /// None only with [`State::Ready`].
    pub reason: Option<Reason>,
    pub before: Option<Window>,
    pub after: Option<Window>,
    /// Only with [`State::Ready`].
    pub trend: Option<Trend>,
    /// What else the same sessions show, one line each. Empty before
    /// [`State::Early`] and when nothing was kept from before the change.
    pub side: Vec<String>,
}

/// Whether costs from before count other models, or at other prices, than those of
/// now. A model without a price then has an empty one: the sessions that it left out
/// would count now, whether it was used since or not.
pub(crate) fn repriced<'a>(
    before: impl IntoIterator<Item = (&'a str, &'a str)>,
    now: impl Fn(&str) -> Option<&'a str>,
) -> bool {
    before.into_iter().any(|(model, price)| {
        if price.is_empty() {
            crate::model_prices::lookup(model).is_some()
        } else {
            now(model).is_some_and(|now| now != price)
        }
    })
}

pub(crate) fn compare(
    measure: Measure,
    started: DateTime<Utc>,
    end: DateTime<Utc>,
    before: Result<Window, Reason>,
    after: Result<Window, Reason>,
) -> Comparison {
    let days = end.signed_duration_since(started).num_days();
    let few = |window: &Window| window.of < measure.minimum();
    let repriced = |before: &Window, after: &Window| {
        let prices = before.prices.iter();
        repriced(
            prices.map(|(model, price)| (model.as_str(), price.as_str())),
            |model| after.prices.get(model).map(String::as_str),
        )
    };
    let (state, reason) = match (&before, &after) {
        (Err(reason), _) => (State::Unknown, Some(*reason)),
        (Ok(before), _) if few(before) => (State::Unknown, Some(Reason::TooFewBefore)),
        (_, Err(reason)) if days < COMPARE_DAYS => (State::Collecting, Some(*reason)),
        (_, Err(reason)) => (State::Unknown, Some(*reason)),
        (Ok(before), Ok(after)) if repriced(before, after) => {
            (State::Unknown, Some(Reason::PriceChanged))
        }
        _ if days < EARLY_DAYS => (State::Collecting, Some(Reason::Under30Days)),
        _ if days < COMPARE_DAYS => (State::Early, Some(Reason::Under30Days)),
        (_, Ok(after)) if few(after) => (State::Unknown, Some(Reason::TooFewAfter)),
        _ => (State::Ready, None),
    };
    let (before, after) = (before.ok(), after.ok());
    let trend = match (&before, &after) {
        (Some(before), Some(after)) if state == State::Ready => Some(trend(measure, before, after)),
        _ => None,
    };
    Comparison {
        measure,
        started,
        end,
        state,
        reason,
        before,
        after,
        trend,
        side: Vec::new(),
    }
}

pub(crate) fn trend(measure: Measure, before: &Window, after: &Window) -> Trend {
    let (earlier, later) = (before.value(measure), after.value(measure));
    if (later - earlier).abs() < earlier * DIFFERENCE_MIN {
        return Trend::NoClearChange;
    }
    // The sessions must agree with the totals, so one large session decides nothing.
    match (
        later.total_cmp(&earlier),
        separated(&before.samples, &after.samples),
    ) {
        (Ordering::Less, Some(Ordering::Less)) => Trend::Lower,
        (Ordering::Greater, Some(Ordering::Greater)) => Trend::Higher,
        _ => Trend::NoClearChange,
    }
}

/// Whether the later values rank lower or higher than the earlier ones, by the
/// Mann-Whitney test with its normal approximation. `None` when it can't tell.
fn separated(before: &BTreeMap<u64, u64>, after: &BTreeMap<u64, u64>) -> Option<Ordering> {
    let mut all = BTreeMap::<u64, (f64, f64)>::new();
    for (&value, &count) in before {
        all.entry(value).or_default().0 += count as f64;
    }
    for (&value, &count) in after {
        all.entry(value).or_default().1 += count as f64;
    }
    let (mut seen, mut later, mut ranks, mut ties) = (0., 0., 0., 0.);
    for (theirs, ours) in all.into_values() {
        let size: f64 = theirs + ours;
        ranks += ours * (seen + (size + 1.) / 2.);
        ties += size.powi(3) - size;
        later += ours;
        seen += size;
    }
    let earlier = seen - later;
    let distance = ranks - later * (later + 1.) / 2. - earlier * later / 2.;
    let variance = earlier * later / 12. * (seen + 1. - ties / (seen * (seen - 1.)));
    ((distance.abs() - 0.5) / variance.sqrt() > SEPARATED_MIN).then(|| distance.total_cmp(&0.))
}

impl Comparison {
    /// One line with the state and, when there are any, the numbers.
    pub fn headline(&self) -> String {
        let measure = self.measure;
        let day = self.end.signed_duration_since(self.started).num_days();
        let of = |window: &Option<Window>| window.as_ref().map_or(0, |window| window.of);
        let minimum = measure.minimum();
        let why = match (self.state, self.reason, &self.before, &self.after) {
            (State::Ready, _, Some(before), Some(after)) => {
                return format!(
                    "{}: {} → {} {}",
                    if self.trend == Some(Trend::NoClearChange) {
                        "No clear change"
                    } else {
                        "After the change"
                    },
                    before.value_text(measure),
                    after.value_text(measure),
                    measure.value_unit()
                );
            }
            (State::Early, _, _, Some(after)) => {
                return format!("Early result: {}", after.text(measure));
            }
            (_, Some(Reason::Under30Days), _, Some(after)) => {
                format!(
                    "day {day} of {COMPARE_DAYS}, {} so far",
                    measure.units(after.of)
                )
            }
            (_, Some(Reason::TooFewBefore), before, _) => {
                format!("{} before, {minimum} needed", measure.units(of(before)))
            }
            // The change itself can do this, such as another model instead of this one.
            (_, Some(Reason::TooFewAfter), _, Some(after)) if after.of == 0 => {
                format!("{} after the change", measure.units(0))
            }
            (_, Some(Reason::TooFewAfter), _, after) => {
                format!("{} after, {minimum} needed", measure.units(of(after)))
            }
            (_, Some(Reason::IncompleteScan), ..) => "the last scan was incomplete".to_owned(),
            (_, Some(Reason::NoBaseline), ..) => "no numbers from before the change".into(),
            (_, Some(Reason::CountedDifferently), ..) => {
                "an older version counted the numbers before the change in another way".into()
            }
            (_, Some(Reason::CostUnknown), ..) => "some requests have no list price".into(),
            (_, Some(Reason::PriceChanged), ..) => "the list price of a model changed".into(),
            _ => "no scan since the change".into(),
        };
        let state = if self.state == State::Collecting {
            "Collecting"
        } else {
            "Unknown"
        };
        format!("{state}: {why}")
    }

    /// The headline, the numbers of both windows with their dates, and what to
    /// keep in mind.
    pub fn text(&self) -> String {
        let date = |time: DateTime<Utc>| time.format("%Y-%m-%d");
        let from = |days| date(self.started + Duration::days(days));
        let mut lines = vec![self.headline()];
        for (label, window) in [("Before", &self.before), ("After", &self.after)] {
            if let Some(window) = window
                && self.state != State::Collecting
                && self.reason != Some(Reason::PriceChanged)
            {
                lines.push(format!(
                    "{label}: {}, {} to {}",
                    window.text(self.measure),
                    date(window.start),
                    date(window.end)
                ));
            }
        }
        match self.state {
            State::Collecting => lines.push(format!(
                "Early result from {}, comparison from {}.",
                from(EARLY_DAYS),
                from(COMPARE_DAYS)
            )),
            State::Early => lines.push(format!(
                "Too early to compare. Rescan from {} on.",
                from(COMPARE_DAYS)
            )),
            State::Ready | State::Unknown => {}
        }
        lines.extend(self.side.iter().cloned());
        if matches!(self.state, State::Early | State::Ready) {
            lines.push("Other things may have changed too.".into());
        }
        lines.join("\n")
    }
}
