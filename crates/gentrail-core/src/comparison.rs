//! The numbers from before and after a change, and what they can say.
//!
//! They never say that the change is the reason. Whatever can't be compared is
//! unknown with a reason, and never 0.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "comparison_tests.rs"]
mod tests;

use crate::report::format_count;
use chrono::{DateTime, Duration, Utc};
use std::cmp::Ordering;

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
}

impl Measure {
    /// Fewer than this in a window say nothing.
    fn minimum(self) -> u64 {
        match self {
            Self::Matches => 10,
        }
    }

    fn units(self, count: u64) -> String {
        let (one, many) = match self {
            Self::Matches => ("session", "sessions"),
        };
        let unit = if count == 1 { one } else { many };
        format!("{} {unit}", format_count(count))
    }

    /// What follows the values of both windows.
    fn value_unit(self) -> &'static str {
        match self {
            Self::Matches => "of sessions",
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Under30Days,
    /// No scan has looked at the time after the change.
    NotScanned,
    IncompleteScan,
    /// The scan before the change kept no complete numbers.
    NoBaseline,
    TooFewBefore,
    TooFewAfter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trend {
    Lower,
    Higher,
    NoClearChange,
}

/// The numbers of one window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub start: DateTime<Utc>,
    /// Exclusive.
    pub end: DateTime<Utc>,
    /// The part of `of` that counts.
    pub amount: u64,
    pub of: u64,
    /// Values for the rank test, each with the number of sessions that have it.
    samples: Vec<(u64, u64)>,
}

impl Window {
    pub(crate) fn sessions(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        matched: u32,
        sessions: u32,
    ) -> Self {
        let (matched, sessions) = (u64::from(matched), u64::from(sessions));
        Self {
            start,
            end,
            amount: matched,
            of: sessions,
            samples: vec![(0, sessions.saturating_sub(matched)), (1, matched)],
        }
    }

    fn value(&self) -> f64 {
        self.amount as f64 / self.of.max(1) as f64
    }

    fn value_text(&self) -> String {
        format!("{:.0}%", self.value() * 100.)
    }

    fn text(&self, measure: Measure) -> String {
        let (amount, of) = (format_count(self.amount), measure.units(self.of));
        match measure {
            Measure::Matches => format!("{amount} of {of} had a match"),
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
    let (state, reason) = match (&before, &after) {
        (Err(reason), _) => (State::Unknown, Some(*reason)),
        (Ok(before), _) if few(before) => (State::Unknown, Some(Reason::TooFewBefore)),
        (_, Err(reason)) if days < COMPARE_DAYS => (State::Collecting, Some(*reason)),
        (_, Err(reason)) => (State::Unknown, Some(*reason)),
        _ if days < EARLY_DAYS => (State::Collecting, Some(Reason::Under30Days)),
        _ if days < COMPARE_DAYS => (State::Early, Some(Reason::Under30Days)),
        (_, Ok(after)) if few(after) => (State::Unknown, Some(Reason::TooFewAfter)),
        _ => (State::Ready, None),
    };
    let (before, after) = (before.ok(), after.ok());
    let trend = match (&before, &after) {
        (Some(before), Some(after)) if state == State::Ready => Some(trend(before, after)),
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
    }
}

fn trend(before: &Window, after: &Window) -> Trend {
    let (earlier, later) = (before.value(), after.value());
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
fn separated(before: &[(u64, u64)], after: &[(u64, u64)]) -> Option<Ordering> {
    let mut all: Vec<_> = before
        .iter()
        .map(|&(value, count)| (value, count as f64, 0.))
        .chain(
            after
                .iter()
                .map(|&(value, count)| (value, count as f64, count as f64)),
        )
        .collect();
    all.sort_unstable_by_key(|(value, ..)| *value);
    let (mut seen, mut later, mut ranks, mut ties) = (0., 0., 0., 0.);
    for equal in all.chunk_by(|a, b| a.0 == b.0) {
        let size: f64 = equal.iter().map(|(_, count, _)| count).sum();
        let ours: f64 = equal.iter().map(|(_, _, later)| later).sum();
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
                    before.value_text(),
                    after.value_text(),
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
            (_, Some(Reason::TooFewAfter), _, after) => {
                format!("{} after, {minimum} needed", measure.units(of(after)))
            }
            (_, Some(Reason::IncompleteScan), ..) => "the last scan was incomplete".to_owned(),
            (_, Some(Reason::NoBaseline), ..) => "no numbers from before the change".into(),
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
        if matches!(self.state, State::Early | State::Ready) {
            lines.push("Other things may have changed too.".into());
        }
        lines.join("\n")
    }
}
