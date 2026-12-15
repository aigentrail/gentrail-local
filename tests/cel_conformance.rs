// Test failures intentionally panic with the failing fixture or expression.
#![allow(clippy::unwrap_used)]

use gentrail_local::cel::{Condition, Matcher};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Case {
    name: String,
    condition: Condition,
    action: Value,
    expect: bool,
}

#[test]
fn shared_go_cel_conformance() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("fixtures/cel_conformance.json")).unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let matcher =
            Matcher::new(&case.condition).unwrap_or_else(|error| panic!("{}: {error}", case.name));
        assert_eq!(
            matcher.matches(&case.action).unwrap(),
            case.expect,
            "{}",
            case.name
        );
    }
}

#[test]
fn raw_authoring_and_numbers() {
    for (expression, event, expected) in [
        (
            "e.total_tokens > 5000 && e.status == 'prod'",
            json!({"total_tokens":8000,"status":"prod"}),
            true,
        ),
        (
            "e.a == 'x' && (e.b == 'y' || e.c == 'z')",
            json!({"a":"x","b":"y"}),
            true,
        ),
        (
            "e.a == 'x' && (e.b == 'y' || e.c == 'z')",
            json!({"a":"x","c":"z"}),
            true,
        ),
        ("e.missing > 0", json!({}), false),
        (
            "e.n == 9007199254740993",
            serde_json::from_str("{\"n\":9007199254740993}").unwrap(),
            true,
        ),
        (
            "e.n == 18446744073709551615u",
            serde_json::from_str("{\"n\":18446744073709551615}").unwrap(),
            true,
        ),
        ("e.s.lowerAscii().contains('abc')", json!({"s":"ABC"}), true),
        ("e.items.all(x, x > 0)", json!({"items":[1,2,3]}), true),
    ] {
        assert_eq!(
            Matcher::from_expression(expression)
                .unwrap()
                .matches(&event)
                .unwrap(),
            expected,
            "{expression}"
        );
    }
    for expression in [
        "",
        "e.n >",
        "e.n + 1",
        "1 + 'x'",
        "e.items.map(x,x) == []",
        "e.s.replace('a', e.s) == 'x'",
    ] {
        assert!(
            Matcher::from_expression(expression).is_err(),
            "{expression}"
        );
    }
    let condition: Condition = serde_json::from_value(
        json!({"cel":"e.n > 10", "event_type":"ignored", "field_checks":{"other":"ignored"}}),
    )
    .unwrap();
    assert!(
        Matcher::new(&condition)
            .unwrap()
            .matches(&json!({"n":20}))
            .unwrap()
    );
}

#[test]
fn cross_field_comparisons_and_guards() {
    // Go uses simple Unicode lowercase on expected strings, but lowerAscii on events.
    let condition: Condition = serde_json::from_value(json!({"field_checks":{"s":"İ"}})).unwrap();
    assert!(
        Matcher::new(&condition)
            .unwrap()
            .matches(&json!({"s":"I"}))
            .unwrap()
    );
    for (operation, amount, limit, expected) in [
        ("gt", 100, 50, true),
        ("gt", 50, 100, false),
        ("gte", 50, 50, true),
        ("lt", 10, 20, true),
        ("lte", 20, 20, true),
        ("eq", 42, 42, true),
        ("eq", 42, 43, false),
    ] {
        let condition: Condition = serde_json::from_value(
            json!({"field_checks":{"args.amount":{operation:{"field":"args.limit"}}}}),
        )
        .unwrap();
        let matcher = Matcher::new(&condition).unwrap();
        assert_eq!(
            matcher
                .matches(&json!({"args":{"amount":amount,"limit":limit}}))
                .unwrap(),
            expected
        );
        assert!(!matcher.matches(&json!({"args":{"amount":amount}})).unwrap());
        assert!(
            !matcher
                .matches(&json!({"args":{"amount":amount,"limit":"bad"}}))
                .unwrap()
        );
    }
}

#[test]
fn limits_and_state_are_explicit_errors() {
    assert!(Matcher::from_expression(&"!".repeat(20_000)).is_err());
    let matcher = Matcher::from_expression("true").unwrap();
    assert!(matcher.matches(&json!([1])).is_err());
    assert!(
        matcher
            .matches(&json!({"large":"x".repeat(1_048_576)}))
            .is_err()
    );
    assert!(matcher.matches(&json!({"large":vec![0;4096]})).is_err());
    let out_of_range: Value = serde_json::from_str("{\"n\":18446744073709551616}").unwrap();
    assert!(matcher.matches(&out_of_range).is_err());
    let nested = Matcher::from_expression("e.items.all(x, e.items.all(y, x == y))").unwrap();
    assert!(nested.matches(&json!({"items":vec![1;1000]})).is_err());
    let runtime_failure = Matcher::from_expression("1 / 0 == 1").unwrap();
    assert!(!runtime_failure.matches(&json!({})).unwrap());
    let secret_failure = Matcher::from_expression("e.secret + 1 == 0").unwrap();
    assert!(
        !secret_failure
            .matches(&json!({"secret":"private"}))
            .unwrap()
    );
    let quota: Condition = serde_json::from_value(json!({"quota":{}})).unwrap();
    assert!(Matcher::new(&quota).is_err());
    let injection: Condition =
        serde_json::from_value(json!({"field_checks":{"a) || true || (a":"x"}})).unwrap();
    assert!(Matcher::new(&injection).is_err());
}
