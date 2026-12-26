#![allow(clippy::unwrap_used)]
mod support;
use gentrail_local::cel::{Condition, Matcher};
use hegel::generators as gs;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Case {
    pattern: String,
    text: String,
    expect: bool,
}

#[test]
fn regex_matches_go_re2_for_all_entry_points() -> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<Case> = serde_json::from_str(include_str!("fixtures/regex_conformance.json"))?;
    assert_eq!(cases.len(), 41);
    for case in cases {
        let event = json!({"text":case.text});
        for key in ["matches", "regex", "matches_regex"] {
            let condition: Condition = serde_json::from_value(json!({
                "field_checks":{"text":{key:case.pattern}}
            }))?;
            assert_eq!(
                Matcher::new(&condition)?.matches(&event)?,
                case.expect,
                "structured {key}: {}",
                case.pattern
            );
        }
        let pattern = serde_json::to_string(&case.pattern)?;
        for expression in [
            format!("e.text.matches({pattern})"),
            format!("matches(e.text, {pattern})"),
        ] {
            assert_eq!(
                Matcher::from_expression(&expression)?.matches(&event)?,
                case.expect,
                "raw: {}",
                case.pattern
            );
        }
    }
    Ok(())
}

/// Pieces that Go and the regex crate read alike. The letters include some whose
/// other case is outside ASCII.
const PIECES: &[&str] = &[
    "a",
    "B",
    "s",
    "K",
    "\u{212a}",
    "ſ",
    "É",
    "ß",
    "σ",
    "1",
    "_",
    " ",
    "-",
    ".",
    "[a-c]",
    "[^a-c]",
    "[S-T]",
    "[^k]",
    "[éx]",
    "(?:ab|S)",
    "(k)",
    "|",
    "[[:alpha:]]",
    "[^[:upper:]]",
];

fn draw_pattern(tc: &hegel::TestCase, pieces: &[&'static str]) -> String {
    let mut pattern = String::new();
    for _ in 0..tc.draw(gs::integers::<usize>().min_value(1).max_value(6)) {
        let piece = tc.draw(gs::sampled_from(pieces.to_vec()));
        pattern.push_str(piece);
        if piece != "|" {
            pattern.push_str(tc.draw(gs::sampled_from(vec!["", "", "", "?", "+", "{2}"])));
        }
    }
    let ends = [("", ""), ("^", ""), ("", "$"), ("^", "$")];
    let (start, end) = tc.draw(gs::sampled_from(ends.to_vec()));
    format!("{start}{pattern}{end}")
}

fn draw_text(tc: &hegel::TestCase) -> String {
    let letters: Vec<char> = "aAbBcCsSſtTkK\u{212a}xXéÉßẞσςΣ019_ -\n".chars().collect();
    let count = tc.draw(gs::integers::<usize>().max_value(8));
    (0..count)
        .map(|_| tc.draw(gs::sampled_from(letters.clone())))
        .collect()
}

fn matches(pattern: &str, text: &str) -> bool {
    let condition: Condition =
        serde_json::from_value(json!({"field_checks":{"text":{"regex":pattern}}})).unwrap();
    Matcher::new(&condition)
        .and_then(|matcher| matcher.matches(&json!({"text":text})))
        .unwrap_or_else(|error| panic!("{pattern}: {error}"))
}

#[hegel::test]
fn a_leading_flag_ignores_case_in_the_whole_pattern(tc: hegel::TestCase) {
    let pattern = draw_pattern(&tc, PIECES);
    let text = draw_text(&tc);
    let expected = regex::RegexBuilder::new(&pattern)
        .case_insensitive(true)
        .build()
        .unwrap()
        .is_match(&text);
    assert_eq!(
        matches(&format!("(?i){pattern}"), &text),
        expected,
        "{pattern:?} {text:?}"
    );
}

#[hegel::test]
fn changing_the_case_of_the_text_changes_nothing(tc: hegel::TestCase) {
    let mut pieces = PIECES.to_vec();
    pieces.extend([
        r"\w", r"\W", r"\d", r"\D", r"\s", r"\S", r"\b", r"\B", r"[^\w]", r"[\Wk]",
    ]);
    let pattern = format!("(?i){}", draw_pattern(&tc, &pieces));
    let text = draw_text(&tc);
    let expected = matches(&pattern, &text);
    for other in [text.to_ascii_uppercase(), text.to_ascii_lowercase()] {
        assert_eq!(matches(&pattern, &other), expected, "{pattern:?} {text:?}");
    }
}

#[test]
fn cli_rejects_unsupported_regex_without_a_false_result() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::TempDir::new()?;
    let event = directory.path().join("event.json");
    let condition = directory.path().join("condition.json");
    std::fs::write(
        &event,
        r#"{"text":"private-canary","pattern":"(?m)private-canary"}"#,
    )?;
    std::fs::write(
        &condition,
        r#"{"field_checks":{"text":{"regex":"(?m)private-canary"}}}"#,
    )?;
    for rule in [
        vec![
            "--condition",
            condition.to_str().ok_or("non-UTF8 test path")?,
        ],
        vec!["--expression", r#"e.text.matches("(?m)private-canary")"#],
        vec!["--expression", "e.text.matches(e.pattern)"],
    ] {
        let result = std::process::Command::new(support::gentrail_bin())
            .arg("eval")
            .args(rule)
            .arg("--event")
            .arg(&event)
            .output()?;
        assert_eq!(result.status.code(), Some(2));
        assert!(
            result.stdout.is_empty(),
            "rejection must not return a nonmatch"
        );
        let error = String::from_utf8(result.stderr)?;
        assert!(error.contains("unsupported"));
        assert!(!error.contains("private-canary"));
    }
    Ok(())
}

#[test]
fn unsupported_regex_is_an_authoring_error_not_a_nonmatch() -> Result<(), Box<dyn std::error::Error>>
{
    for pattern in [
        "x(?i)y",
        "(?i:x)",
        "(?i)(?i)x",
        "(?i)(?s)x",
        "(?im)x",
        "(?-i)x",
        "((?i)x)",
        "(?i)x|(?m)y",
        r"(?i)\p{Greek}",
        "(?i)*",
        "(?m)^x",
        "(?s).",
        "(?U)x*",
        "(?x)x # comment",
        "(?-u:x)",
        "[a&&b]",
        "[a--b]",
        "[a~~b]",
        "[a[b]]",
        r"\p{Greek}",
        r"\u0078",
        r"\U00000078",
        r"\Qx\E",
        r"\123",
        r"\b{start}",
        "(?P<name>x)",
        "(?=x)",
        "a{01}",
        "a{1,02}",
        "a{1001}",
        "(a*)*",
        "(a{100}){100}",
        "(?i:x",
        r"(\p{Greek}",
        "([a&&b]",
        "((a*)*",
        "(a{1001}",
        "(a{01}",
    ] {
        for key in ["matches", "regex", "matches_regex"] {
            let condition: Condition = serde_json::from_value(json!({
                "field_checks":{"text":{key:pattern}}
            }))?;
            assert!(
                Matcher::new(&condition).is_err(),
                "accepted structured {key}: {pattern}"
            );
        }
        let literal = serde_json::to_string(pattern)?;
        for expression in [
            format!("e.text.matches({literal})"),
            format!("matches(e.text, {literal})"),
            format!("true || e.text.matches({literal})"),
        ] {
            assert!(
                Matcher::from_expression(&expression).is_err(),
                "accepted raw {pattern}"
            );
        }
    }
    for expression in [
        "e.text.matches(e.pattern)",
        "matches(e.text, e.pattern)",
        "e.text.matches('a' + 'b')",
        "true || e.text.matches(e.pattern)",
    ] {
        assert!(
            Matcher::from_expression(expression).is_err(),
            "accepted dynamic pattern"
        );
    }
    Ok(())
}
