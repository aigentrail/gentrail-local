mod support;
use gentrail_local::cel::{Condition, Matcher};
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
    assert_eq!(cases.len(), 25);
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

#[test]
fn cli_rejects_unsupported_regex_without_a_false_result() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::TempDir::new()?;
    let event = directory.path().join("event.json");
    let condition = directory.path().join("condition.json");
    std::fs::write(
        &event,
        r#"{"text":"private-canary","pattern":"(?i)private-canary"}"#,
    )?;
    std::fs::write(
        &condition,
        r#"{"field_checks":{"text":{"regex":"(?i)private-canary"}}}"#,
    )?;
    for rule in [
        vec![
            "--condition",
            condition.to_str().ok_or("non-UTF8 test path")?,
        ],
        vec!["--expression", r#"e.text.matches("(?i)private-canary")"#],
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
        "(?i)x",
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
