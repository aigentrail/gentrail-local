use super::*;
use crate::analysis::Analysis;
use crate::comparison::{Reason, compare};
use crate::report::ProjectMetrics;
use chrono::Duration;
use serde_json::json;
use std::path::Path;

fn changed() -> DateTime<Utc> {
    "2026-02-01T00:00:00Z".parse().unwrap()
}

/// One omp session with an edit and a test.
struct Made {
    project: &'static str,
    minutes: i64,
    usd: Option<f64>,
    /// `None` hides the result of the test behind a pipe.
    passed: Option<bool>,
    /// Model calls that failed, of 10.
    failed: usize,
    /// The same call that fails three times in a row.
    retries: bool,
}

const MADE: Made = Made {
    project: "api",
    minutes: 10,
    usd: Some(0.5),
    passed: Some(true),
    failed: 4,
    retries: false,
};

fn write(home: &Path, name: &str, at: DateTime<Utc>, made: &Made) {
    let call = |id: &str, tool: &str, arguments: serde_json::Value, usd: Option<f64>| {
        let mut usage = json!({"input": 100, "output": 10});
        if let Some(usd) = usd {
            usage["cost"] = json!({"total": usd});
        }
        json!({"type":"message","message":{"role":"assistant","model":"made-up-large",
            "stopReason":"toolUse","usage":usage,
            "content":[{"type":"toolCall","id":id,"name":tool,"arguments":arguments}]}})
    };
    let result = |id: &str, failed: bool| {
        json!({"type":"message","message":{"role":"toolResult","toolCallId":id,
            "isError":failed,"content":[{"type":"text","text":"done"}]}})
    };
    let test = if made.passed.is_some() {
        "cargo test"
    } else {
        "cargo test | tail -5"
    };
    // Without a price the first call makes the cost of the session unknown.
    let mut records = vec![
        call("edit", "edit", json!({"path":"src/a.rs"}), made.usd),
        result("edit", false),
    ];
    for index in 0..9 {
        records.push(json!({"type":"message","message":{"role":"assistant",
            "model":"made-up-large","content":[],
            "usage": if index < made.failed { json!({}) } else {
                json!({"input":1,"output":1,"cost":{"total":0.000001}})
            },
            "stopReason": if index < made.failed { "error" } else { "stop" }}}));
    }
    for index in 0..if made.retries { 3 } else { 0 } {
        let id = format!("retry{index}");
        records.push(call(
            &id,
            "bash",
            json!({"command":"make deploy"}),
            Some(0.000001),
        ));
        records.push(result(&id, true));
    }
    records.push(call(
        "test",
        "bash",
        json!({"command": test}),
        Some(0.000001),
    ));
    records.push(result("test", made.passed == Some(false)));
    let last = records.len() - 1;
    let mut text = json!({"type":"session","id":name,"cwd":format!("/work/{}", made.project),
        "timestamp":at})
    .to_string();
    for (index, mut record) in records.into_iter().enumerate() {
        record["id"] = json!(format!("{name}-{index}"));
        record["timestamp"] = json!(if index == last {
            at + Duration::minutes(made.minutes)
        } else {
            at
        });
        text.push_str(&format!("\n{record}"));
    }
    let folder = home.join(".omp/agent/sessions/work");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(format!("{name}.jsonl")), text + "\n").unwrap();
}

/// One session at noon of each of these days from the change.
fn days(home: &Path, days: std::ops::Range<i64>, made: impl Fn(i64) -> Made) {
    for day in days {
        let at = changed() + Duration::days(day) + Duration::hours(12);
        write(home, &format!("day{day}"), at, &made(day));
    }
}

fn scan(home: &Path, day: i64) -> Analysis {
    let end = changed() + Duration::days(day);
    crate::scan::analyze(home, end, &Scope::User).unwrap()
}

fn before(day: i64) -> Made {
    match day {
        // No price, a test with a hidden result, and a failed test.
        -1 => Made { usd: None, ..MADE },
        -2 => Made {
            passed: None,
            ..MADE
        },
        -6..=-3 => Made {
            passed: Some(false),
            ..MADE
        },
        _ => MADE,
    }
}

fn after(day: i64) -> Made {
    Made {
        minutes: 4,
        usd: Some(if day % 2 == 0 { 0.8 } else { 0.9 }),
        failed: 1,
        ..MADE
    }
}

fn problem_result(home: &Path, day: i64) -> Comparison {
    let analysis = scan(home, day);
    let changes = analysis.ranking.changes.into_values();
    changes.map(|change| change.comparison).next().unwrap()
}

fn mark_problem(home: &Path) {
    let analysis = scan(home, 0);
    let problem = &analysis.report.problems[0];
    crate::problem_changes::mark(home, &Scope::User, problem, changed(), changed()).unwrap();
}

// Integration: A named problem, from the files to the lines below the result.
#[test]
fn a_named_problem_shows_what_else_changed() {
    let home = crate::test_home().unwrap();
    let home = home.path();
    days(home, -24..0, before);
    mark_problem(home);
    days(home, 0..30, after);

    let early = problem_result(home, 12);
    assert_eq!(early.state, State::Early);
    assert_eq!(
        early.side,
        [
            "Also in these sessions (24 before, 12 after):",
            "Cost: Not enough sessions yet (12 of 20). Left out without a known cost: 1 and 0",
            "Active time: Not enough sessions yet (12 of 20)",
            "Tested after the last edit: 19 of 23 → 12 of 12 verified. \
             Unknown: 1 and 0, mostly result hidden",
        ]
    );
    let ready = problem_result(home, 30);
    assert_eq!(ready.state, State::Ready);
    assert_eq!(
        ready.side,
        [
            "Also in these sessions (24 before, 30 after):",
            "Cost: $0.50 → $0.85 per session (median). Left out without a known cost: 1 and 0",
            "Active time: 10 min → 4 min per session (median)",
            "Tested after the last edit: 19 of 23 → 30 of 30 verified. \
             Unknown: 1 and 0, mostly result hidden",
        ]
    );
    let text = ready.text();
    assert!(text.contains("Also in these sessions"), "{text}");
    assert!(text.ends_with("Other things may have changed too."));
    // A second scan reads the sessions from the local history.
    assert_eq!(problem_result(home, 30).side, ready.side);

    // A row of a version without these tables still has its main number.
    let history = History::open(home).unwrap();
    history
        .connection
        .execute_batch("DROP TABLE side_baselines; DROP TABLE side_scans")
        .unwrap();
    let kept = crate::problem_changes::list(&history, &Scope::User, ready.end).unwrap();
    let kept = &kept.values().next().unwrap().comparison;
    assert_eq!((kept.state, kept.trend), (State::Ready, ready.trend));
    assert!(kept.side.is_empty());
    drop(history);
    let again = problem_result(home, 30);
    assert_eq!(again.state, State::Ready);
    assert!(again.side.is_empty());
}

// Integration: The same for a tracked suggestion, with a pause of a day.
#[test]
fn a_suggestion_shows_what_else_changed() {
    let home = crate::test_home().unwrap();
    let home = home.path();
    days(home, -22..0, |day| Made {
        retries: day % 2 == 0,
        // All but one of these are a day long with a pause, which isn't active time.
        minutes: if day < -1 { 24 * 60 } else { 10 },
        ..MADE
    });
    let analysis = scan(home, 0);
    let item = analysis
        .recommendations
        .iter()
        .find(|item| item.id.starts_with("omp-"))
        .unwrap();
    crate::impact::track_at(home, &Scope::User, item, changed(), changed()).unwrap();
    days(home, 0..30, |_| Made { minutes: 3, ..MADE });
    let analysis = scan(home, 30);
    let history = History::open(home).unwrap();
    let result = crate::impact::comparison(
        &history,
        &Scope::User,
        &item.id,
        analysis.report.window_end_exclusive,
    )
    .unwrap()
    .unwrap();
    assert_eq!(result.state, State::Ready);
    assert_eq!(
        result.side,
        [
            "Also in these sessions (22 before, 30 after):",
            "Cost: no clear change, $0.50 → $0.50 per session (median)",
            "Active time: under 1 min → 3 min per session (median)",
            "Tested after the last edit: no clear change, 22 of 22 → 30 of 30 verified",
        ]
    );
}

const PRICE: (&str, &str) = ("m", "[1.0]");

fn rows(project: Option<u32>, count: usize) -> Vec<Row> {
    (0..count)
        .map(|_| {
            Row(
                Source::Omp,
                project,
                changed().timestamp_millis(),
                Some(1_000_000),
                600,
                Some(verification::State::Verified),
                vec![0],
            )
        })
        .collect()
}

fn made_sample(rows: Vec<Row>) -> Sample {
    Sample {
        prices: vec![(PRICE.0.into(), PRICE.1.into())],
        rows: Some(rows),
    }
}

fn result(day: i64) -> Comparison {
    let window = || Window::sessions(changed(), changed(), 5, 20);
    let end = changed() + Duration::days(day);
    compare(Measure::Matches, changed(), end, Ok(window()), Ok(window()))
}

fn side(before: Vec<Row>, after: Vec<Row>) -> Vec<String> {
    let (before, after) = (made_sample(before), made_sample(after));
    lines(&result(30), &before, &after, &[])
}

// Exhaustive: Each side of the project rule.
#[test]
fn only_projects_with_enough_sessions_in_both_windows_count() {
    const DIFFERENT: &str = "The work was too different to compare the rest.";
    // Half of each window is in the shared project.
    let mut before = rows(Some(1), 20);
    before.extend(rows(Some(2), 20));
    let mut after = rows(Some(1), 20);
    after.extend(rows(Some(3), 20));
    assert_eq!(
        side(before, after)[0],
        "Also in these sessions (20 before, 20 after):"
    );
    let mut after = rows(Some(1), 19);
    after.extend(rows(Some(3), 20));
    assert_eq!(side(rows(Some(1), 20), after), [DIFFERENT]);
    // Four sessions of a project in one window are too few.
    let mut after = rows(Some(2), 30);
    after.extend(rows(Some(1), 4));
    assert_eq!(side(rows(Some(1), 40), after), [DIFFERENT]);
    let unnamed = side(rows(None, 30), rows(None, 30));
    assert!(unnamed[0].contains("Most have no project"), "{unnamed:?}");
    // With hardly any sessions yet, the lines say so instead.
    assert_eq!(
        side(rows(Some(1), 40), rows(Some(2), 3))[1],
        "Cost: Not enough sessions yet (3 of 20)"
    );
}

// Exhaustive: Each reason for a line without numbers or without a verdict.
#[test]
fn a_line_says_why_it_has_no_numbers() {
    let all = side(rows(Some(1), 6), rows(Some(1), 30));
    assert_eq!(
        all[1..],
        [
            "Cost: Not enough sessions before the change (6 of 20)",
            "Active time: Not enough sessions before the change (6 of 20)",
            "Tested after the last edit: Not enough sessions before the change (6 of 10)",
        ]
    );

    let before = made_sample(rows(Some(1), 20));
    let mut after = made_sample(rows(Some(1), 20));
    after.prices[0].1 = "[2.0]".into();
    let repriced = lines(&result(30), &before, &after, &[]);
    assert_eq!(
        repriced[1],
        "Cost: unknown. The list price of a model changed."
    );
    assert!(repriced[2].contains("10 min → 10 min"), "{repriced:?}");

    let mut unsure = rows(Some(1), 40);
    for (index, row) in unsure.iter_mut().enumerate() {
        row.5 = match index {
            0..10 => Some(verification::State::NotVerified),
            10..15 => None,
            _ => Some(verification::State::Unknown(
                verification::Reason::NoCheckSeen,
            )),
        };
    }
    let tested = side(rows(Some(1), 20), unsure);
    assert_eq!(
        tested[3],
        "Tested after the last edit: too many unknown to compare, 20 of 20 → 0 of 10 verified. \
         Unknown: 0 and 25, mostly no check seen"
    );

    // Only the agents of the main number count.
    let mut others = rows(Some(1), 20);
    others.iter_mut().for_each(|row| row.0 = Source::Codex);
    let (before, after) = (made_sample(rows(Some(1), 20)), made_sample(others));
    let none = lines(&result(12), &before, &after, &[Source::Omp]);
    assert_eq!(none[0], "Also in these sessions (20 before, 0 after):");

    // The median cost of a session is not said twice.
    let mut costs = result(30);
    costs.measure = Measure::SessionCosts;
    let sample = made_sample(rows(Some(1), 20));
    let lines = lines(&costs, &sample, &sample, &[]);
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|line| !line.starts_with("Cost")));
    assert_eq!(costs.reason, None::<Reason>);
}

fn many(count: usize) -> Report {
    let mut report = Report {
        schema_version: 1,
        window_start: changed() - Duration::days(30),
        window_end_exclusive: changed(),
        claude: Default::default(),
        codex: Default::default(),
        pi: Default::default(),
        omp: Default::default(),
        agy: Default::default(),
        coverage: Default::default(),
        diagnostics: Default::default(),
        projects: Default::default(),
        by_agent: Default::default(),
        facts: Default::default(),
        problems: Vec::new(),
        verification: None,
    };
    for index in 0..count {
        let at = changed() - Duration::minutes(index as i64 + 1);
        let metrics = ProjectMetrics {
            sessions: 1,
            estimated_cost_micros: 1_000_000 + index as u64 * 997,
            input_tokens: 1,
            active_ms: index as u64 * 1_013,
            span: Some((at, at)),
            models: BTreeSet::from(["claude-sonnet-5-5".to_owned()]),
            ..ProjectMetrics::default()
        };
        let project = format!("made-up-{}", index % 40);
        report
            .facts
            .add(Source::Claude, &BTreeMap::from([(project, metrics)]));
    }
    report
}

// Integration: Thousands of sessions fit, and too many say so in one line.
#[test]
fn thousands_of_sessions_are_kept_within_the_limit() {
    let home = crate::test_home().unwrap();
    let history = History::open(home.path()).unwrap();
    for (count, kept) in [(5_000, true), (20_000, false)] {
        record(&history, &Scope::User, &many(count)).unwrap();
        keep_before(&history.connection, &Scope::User, "made-up", changed()).unwrap();
        let (length, data): (usize, String) = history
            .connection
            .query_row(
                "SELECT length(data),data FROM side_baselines WHERE id='made-up'",
                [],
                |row| Ok((row.get::<_, i64>(0)? as usize, row.get(1)?)),
            )
            .unwrap();
        assert!(length <= STORE_BYTES_MAX, "{length}");
        let stored: Sample = serde_json::from_str(&data).unwrap();
        assert_eq!(stored.rows.as_ref().map(Vec::len), kept.then_some(count));
        let lines = lines(&result(30), &stored, &stored, &[]);
        assert_eq!(lines.len(), if kept { 4 } else { 1 }, "{lines:?}");
    }
}
