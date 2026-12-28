use super::*;
use hegel::{TestCase, generators as gs};

fn start() -> DateTime<Utc> {
    "2026-02-01T00:00:00Z".parse().unwrap()
}

fn sessions(matched: u32, of: u32) -> Window {
    Window::sessions(start(), start(), matched, of)
}

fn at(day: i64, before: Window, after: Window) -> Comparison {
    let end = start() + Duration::days(day);
    compare(Measure::Matches, start(), end, Ok(before), Ok(after))
}

// Exhaustive: Both sides of each day and minimum that changes the state.
#[test]
fn the_state_follows_the_days_and_the_minimums() {
    for (day, before, after, state, reason) in [
        (0, 10, 0, State::Collecting, Some(Reason::Under30Days)),
        (6, 10, 10, State::Collecting, Some(Reason::Under30Days)),
        (7, 10, 0, State::Early, Some(Reason::Under30Days)),
        (29, 10, 10, State::Early, Some(Reason::Under30Days)),
        (30, 10, 10, State::Ready, None),
        (30, 10, 9, State::Unknown, Some(Reason::TooFewAfter)),
        (0, 9, 10, State::Unknown, Some(Reason::TooFewBefore)),
        (30, 9, 10, State::Unknown, Some(Reason::TooFewBefore)),
    ] {
        let result = at(day, sessions(1, before), sessions(0, after));
        assert_eq!((result.state, result.reason), (state, reason), "day {day}");
        assert_eq!(result.trend.is_some(), state == State::Ready);
    }
    for (day, state) in [(29, State::Collecting), (30, State::Unknown)] {
        let end = start() + Duration::days(day);
        let missing = Err(Reason::IncompleteScan);
        let result = compare(Measure::Matches, start(), end, Ok(sessions(1, 10)), missing);
        assert_eq!(result.state, state);
        assert_eq!(result.reason, Some(Reason::IncompleteScan));
    }
}

// Exhaustive: One case for each verdict and for each rule that withholds one.
#[test]
fn a_verdict_needs_a_large_and_a_separated_difference() {
    for (before, after, trend) in [
        ((15, 20), (4, 20), Trend::Lower),
        ((4, 20), (15, 20), Trend::Higher),
        ((10, 20), (10, 20), Trend::NoClearChange),
        ((0, 20), (0, 20), Trend::NoClearChange),
        // Half as many, but chance does that often with so few sessions.
        ((4, 20), (2, 20), Trend::NoClearChange),
        // Separated with this many sessions, but only 5% lower.
        ((10_000, 20_000), (9_500, 20_000), Trend::NoClearChange),
        ((10_000, 20_000), (8_900, 20_000), Trend::Lower),
    ] {
        let result = at(30, sessions(before.0, before.1), sessions(after.0, after.1));
        assert_eq!(result.trend, Some(trend), "{before:?} {after:?}");
    }
}

#[hegel::test]
fn no_text_claims_a_cause_or_a_number_that_is_unknown(tc: TestCase) {
    let draw = || {
        let of = tc.draw(gs::integers::<u32>().max_value(200));
        sessions(tc.draw(gs::integers::<u32>().max_value(of)), of)
    };
    let (before, after) = (draw(), draw());
    let day = tc.draw(gs::integers::<i64>().min_value(0).max_value(60));
    let result = at(day, before, after);
    let text = result.text();
    for claim in ["because", "saved", "thanks to"] {
        assert!(!text.to_lowercase().contains(claim), "{text}");
    }
    assert!(
        text.lines().all(|line| line.chars().count() <= 80),
        "{text}"
    );
    let numbers = matches!(result.state, State::Early | State::Ready);
    assert_eq!(text.contains("Other things may have changed too"), numbers);
    assert_eq!(
        result.headline().contains('→'),
        result.state == State::Ready
    );
    assert_eq!(result.state == State::Ready, result.reason.is_none());
}
