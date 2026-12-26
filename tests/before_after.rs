//! What a person did about a named problem, from made-up history to the numbers.
#![allow(clippy::unwrap_used)]

use chrono::{DateTime, Duration, Utc};
use gentrail_core::comparison::{Comparison, Reason, State, Trend};
use gentrail_core::{findings::Problem, problem_changes, recommendation_state};
use gentrail_local::{
    analysis::{self, Analysis},
    history::History,
    scope::Scope,
};
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path};

const USER: &Scope = &Scope::User;

/// The day of the change. The history starts 30 days before it.
fn day(days: i64) -> DateTime<Utc> {
    "2026-02-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap() + Duration::days(days)
}

/// One omp session that starts at noon, with a pause of this many hours between
/// its records.
fn session(home: &Path, name: &str, days: i64, pause: i64, records: &[Value]) {
    let path = home.join(format!(".omp/agent/sessions/work/{name}-{days}.jsonl"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut file = fs::File::create(path).unwrap();
    let start = day(days) + Duration::hours(12);
    let header = json!({"type":"session","id":format!("{name}-{days}"),"cwd":"/work/api",
        "timestamp":start});
    writeln!(file, "{header}").unwrap();
    for (index, record) in records.iter().enumerate() {
        let mut record = record.clone();
        record["id"] = json!(format!("{name}-{days}-{index}"));
        record["timestamp"] = json!(start + Duration::hours(pause * index as i64));
        writeln!(file, "{record}").unwrap();
    }
}

fn answer(model: &str, usd: f64, failed: bool) -> Value {
    let usage = if failed {
        json!({})
    } else {
        json!({"input":100,"output":10,"cost":{"total":usd}})
    };
    json!({"type":"message","message":{"role":"assistant","model":model,"content":[],
        "usage":usage,"stopReason":if failed { "error" } else { "stop" }}})
}

/// `failed` of 10 calls.
fn calls(failed: usize) -> Vec<Value> {
    let call = |index| answer("made-up-large", 0.01, index < failed);
    (0..10).map(call).collect()
}

fn background(usd: f64) -> Value {
    json!({"type":"model_usage","purpose":"composer-prediction","model":"claude-sonnet-5-6",
        "usage":{"input":50,"output":5,"cost":{"total":usd}}})
}

fn approval(denied: bool) -> Value {
    let reason = denied.then_some("no interactive UI available");
    json!({"type":"custom","customType":"tool_approval_resolved","data":{
        "toolName":"made_up_eval","approved":!denied,"by":"local","reason":reason}})
}

fn scan(home: &Path, end: DateTime<Utc>) -> Analysis {
    analysis::scan(home, end, USER).unwrap()
}

/// The problem that starts like this, marked on the day of the change.
fn marked(home: &Path, title: &str) -> Problem {
    let first = scan(home, day(0));
    let mut problems = first.report.problems.iter();
    let problem = problems.find(|problem| problem.title().starts_with(title));
    let problem = problem.unwrap().clone();
    problem_changes::mark(home, USER, &problem, day(0), day(0)).unwrap();
    problem
}

/// What a scan on this day says about the only change.
fn result(home: &Path, days: i64) -> Comparison {
    let changes = scan(home, day(days)).ranking.changes;
    assert_eq!(changes.len(), 1);
    changes.into_values().next().unwrap().comparison
}

#[test]
fn a_failing_model_goes_from_collecting_to_a_comparison_and_back() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    for index in -20..0 {
        session(home, "work", index, 0, &calls(4));
    }
    let problem = marked(home, "A model fails");
    // The numbers from before are the ones on the page.
    let page = problem.details(day(-30), day(0));
    assert_eq!(page[0], "omp: 80 of 200 calls failed (40%).");
    assert_eq!(
        result(home, 0).text(),
        "Collecting: no scan since the change\n\
         Early result from 2026-02-08, comparison from 2026-03-03."
    );
    for index in 0..31 {
        session(home, "work", index, 0, &calls(1));
    }
    assert_eq!(
        result(home, 3).headline(),
        "Collecting: day 3 of 30, 30 calls so far"
    );
    assert_eq!(
        result(home, 12).text(),
        "Early result: 12 of 120 calls failed\n\
         Before: 80 of 200 calls failed, 2026-01-02 to 2026-02-01\n\
         After: 12 of 120 calls failed, 2026-02-01 to 2026-02-13\n\
         Too early to compare. Rescan from 2026-03-03 on.\n\
         Also in these sessions (20 before, 12 after):\n\
         Cost: Not enough sessions yet (12 of 20)\n\
         Active time: Not enough sessions yet (12 of 20)\n\
         Tested after the last edit: no sessions with edits.\n\
         Other things may have changed too."
    );
    let ready = result(home, 30);
    assert_eq!(ready.trend, Some(Trend::Lower));
    assert_eq!(
        ready.text(),
        "After the change: 40% → 10% of calls failed\n\
         Before: 80 of 200 calls failed, 2026-01-02 to 2026-02-01\n\
         After: 30 of 300 calls failed, 2026-02-01 to 2026-03-03\n\
         Also in these sessions (20 before, 30 after):\n\
         Cost: $0.06 → $0.09 per session (median)\n\
         Active time: no clear change, under 1 min → under 1 min per session (median)\n\
         Tested after the last edit: no sessions with edits.\n\
         Other things may have changed too."
    );
    // The terminal view opens with the saved scan.
    let history = History::open(home).unwrap();
    let saved = recommendation_state::previous_scan(&history, USER, Some(day(30))).unwrap();
    let saved = saved.unwrap().ranking.changes;
    assert_eq!(saved[&problem.id()].comparison, ready);
    drop(history);

    problem_changes::unmark(home, USER, &problem, day(30)).unwrap();
    assert!(scan(home, day(31)).ranking.changes.is_empty());
    // Again: a new time after it, with the same numbers from before.
    problem_changes::mark(home, USER, &problem, day(31), day(31)).unwrap();
    let again = result(home, 31);
    assert_eq!((again.state, again.started), (State::Collecting, day(31)));
    assert_eq!(again.before, ready.before);
}

// Regression: a key pressed by mistake must not fix the numbers from before.
#[test]
fn a_slip_leaves_no_numbers_from_before() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    for days in 1..=20 {
        session(home, &format!("before-{days}"), -days, 1, &calls(4));
    }
    scan(home, day(0));
    let problem = marked(home, "A model fails often");
    problem_changes::unmark(home, USER, &problem, day(0)).unwrap();
    for days in 0..20 {
        session(home, &format!("later-{days}"), days, 1, &calls(1));
    }
    scan(home, day(30));
    problem_changes::mark(home, USER, &problem, day(30), day(30)).unwrap();
    let before = result(home, 30).before.unwrap();
    assert_eq!((before.start, before.end), (day(0), day(30)));
}

#[test]
fn a_model_that_is_no_longer_used_leaves_nothing_to_compare() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    for index in -20..0 {
        session(home, "work", index, 0, &calls(4));
    }
    marked(home, "A model fails");
    session(home, "other", 2, 0, &[answer("made-up-small", 0.01, false)]);
    let gone = result(home, 30);
    assert_eq!(gone.reason, Some(Reason::TooFewAfter));
    assert_eq!(
        gone.text(),
        "Unknown: no calls after the change\n\
         Before: 80 of 200 calls failed, 2026-01-02 to 2026-02-01\n\
         After: no calls, 2026-02-01 to 2026-03-03"
    );
}

#[test]
fn background_spend_counts_days_and_stops_at_unknown_or_changed_prices() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let spend = |usd| [answer("claude-sonnet-5-6", 0.5, false), background(usd)];
    for index in -20..0 {
        session(home, "work", index, 0, &spend(0.3));
    }
    let problem = marked(home, "Requests beside");
    // A session that is idle for 24 hours is one active day, not two.
    for index in (0..30).step_by(3) {
        let turn = answer("claude-sonnet-5-6", 0.5, false);
        session(home, "idle", index, 24, &[turn.clone(), turn]);
    }
    let ready = result(home, 30);
    assert_eq!(
        ready.text(),
        "After the change: $0.30 → $0 per active day\n\
         Before: $6.00 on 20 active days, 2026-01-02 to 2026-02-01\n\
         After: $0 on 10 active days, 2026-02-01 to 2026-03-03\n\
         Also in these sessions (20 before, 10 after):\n\
         Cost: Not enough sessions yet (10 of 20)\n\
         Active time: Not enough sessions yet (10 of 20)\n\
         Tested after the last edit: no sessions with edits.\n\
         Other things may have changed too."
    );

    // As if the list price had been another one before the change.
    session(home, "work", 4, 0, &spend(0.3));
    let history = History::open(home).unwrap();
    let state = "SELECT state FROM problem_changes WHERE id=?";
    let stored: String = history
        .connection
        .query_row(state, [problem.id()], |row| row.get(0))
        .unwrap();
    let mut row: Value = serde_json::from_str(&stored).unwrap();
    let prices = &mut row["before"]["Ok"]["prices"];
    assert!(prices["claude-sonnet-5-6"].is_string(), "{prices}");
    prices["claude-sonnet-5-6"] = json!("[1.0, 2.0, 0.0, 0.0]");
    let update = "UPDATE problem_changes SET state=? WHERE id=?";
    let changed = [row.to_string(), problem.id()];
    history.connection.execute(update, changed).unwrap();
    drop(history);
    let repriced = result(home, 30);
    assert_eq!(repriced.reason, Some(Reason::PriceChanged));
    assert_eq!(
        repriced.text(),
        "Unknown: the list price of a model changed"
    );

    let unpriced = json!({"type":"model_usage","purpose":"composer-prediction",
        "model":"made-up-unpriced","usage":{"input":50,"output":5}});
    session(home, "unpriced", 5, 0, &[unpriced]);
    assert_eq!(result(home, 30).reason, Some(Reason::CostUnknown));
}

#[test]
fn approvals_and_expensive_sessions_have_their_own_numbers() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let work = |usd: f64, denied: usize| {
        let mut records = vec![answer("claude-sonnet-5-6", usd, false)];
        records.extend((0..4).map(|index| approval(index < denied)));
        records
    };
    for index in -24..0 {
        let usd = if index < -21 { 20.0 } else { 1.0 };
        session(home, "work", index, 0, &work(usd, 3));
    }
    let first = scan(home, day(0));
    for problem in &first.report.problems {
        problem_changes::mark(home, USER, problem, day(0), day(0)).unwrap();
    }
    for index in 0..30 {
        session(home, "work", index, 0, &work(1.05, 0));
    }
    let last = scan(home, day(30)).ranking.changes;
    let texts: Vec<_> = last.values().map(|c| c.comparison.text()).collect();
    assert_eq!(
        texts,
        [
            "After the change: 75% → 0% of requests denied\n\
             Before: 72 of 96 requests denied, 2026-01-02 to 2026-02-01\n\
             After: 0 of 120 requests denied, 2026-02-01 to 2026-03-03\n\
             Also in these sessions (24 before, 30 after):\n\
             Cost: no clear change, $1.00 → $1.05 per session (median)\n\
             Active time: no clear change, under 1 min → under 1 min per session (median)\n\
             Tested after the last edit: no sessions with edits.\n\
             Other things may have changed too.",
            "No clear change: $1.00 → $1.05 per session (median)\n\
             Before: median $1.00 in 24 sessions with a known cost, the top 10% made 74% of the \
             spend, 2026-01-02 to 2026-02-01\n\
             After: median $1.05 in 30 sessions with a known cost, the top 10% made 10% of the \
             spend, 2026-02-01 to 2026-03-03\n\
             Also in these sessions (24 before, 30 after):\n\
             Active time: no clear change, under 1 min → under 1 min per session (median)\n\
             Tested after the last edit: no sessions with edits.\n\
             Other things may have changed too.",
        ]
    );
}

#[test]
fn an_incomplete_scan_and_an_old_database_give_no_numbers() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    for index in -20..30 {
        session(home, "work", index, 0, &calls(4));
    }
    let problem = marked(home, "A model fails");
    let broken = home.join(".omp/agent/sessions/work/broken.jsonl");
    fs::write(&broken, "{\"type\":\"session\"").unwrap();
    for (days, state) in [(10, State::Collecting), (30, State::Unknown)] {
        let result = result(home, days);
        assert_eq!(
            (result.state, result.reason),
            (state, Some(Reason::IncompleteScan))
        );
    }
    fs::remove_file(broken).unwrap();
    assert_eq!(result(home, 30).trend, Some(Trend::NoClearChange));

    // A database from before this table, and a row that a later version wrote.
    let history = History::open(home).unwrap();
    history
        .connection
        .execute_batch("DROP TABLE problem_changes")
        .unwrap();
    assert!(
        problem_changes::list(&history, USER, day(30))
            .unwrap()
            .is_empty()
    );
    drop(history);
    problem_changes::mark(home, USER, &problem, day(30), day(30)).unwrap();
    let result = result(home, 31);
    assert_eq!(result.reason, Some(Reason::NoBaseline));
    History::open(home)
        .unwrap()
        .connection
        .execute_batch("UPDATE problem_changes SET state='{\"later\":1}'")
        .unwrap();
    assert!(scan(home, day(31)).ranking.changes.is_empty());
}
