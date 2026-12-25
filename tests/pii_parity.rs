#![allow(clippy::unwrap_used, clippy::expect_used)]
mod support;

use std::collections::BTreeSet;

use gentrail_local::pii::{self, Kind};

#[derive(serde::Deserialize)]
struct Reference {
    name: String,
    fields: Vec<Field>,
    want: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Field {
    text: String,
    spans: Vec<serde_json::Value>,
    redacted: String,
}

#[test]
fn every_non_secret_corpus_case_matches_go_classes_spans_and_redaction() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/pii_conformance.json")).unwrap();
    for placeholder in corpus["placeholders"].as_object().unwrap().values() {
        let text = placeholder.as_str().unwrap();
        let findings = pii::detect(text).unwrap();
        assert!(!findings.is_empty());
        assert_eq!(pii::redact(text).unwrap(), text);
    }
    let references: Vec<Reference> =
        serde_json::from_str(include_str!("fixtures/pii_non_secret_reference.json")).unwrap();
    // The span reference predates secret detection. Check those cases separately.
    let excluded = [
        "aws key placeholder",
        "aws access key",
        "aws documentation example key",
        "github personal access token",
        "generic api key assignment",
        "env var reference is not a secret",
        "password mentioned in prose",
        "private key block",
    ];
    let selected: Vec<_> = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| !excluded.contains(&case["name"].as_str().unwrap()))
        .collect();
    assert_eq!(selected.len(), 38);
    assert_eq!(references.len(), selected.len());
    assert_eq!(
        references
            .iter()
            .map(|case| case.fields.len())
            .sum::<usize>(),
        40
    );
    for (case, reference) in selected.into_iter().zip(references) {
        assert_eq!(case["name"], reference.name);
        assert_eq!(case["want"], serde_json::json!(reference.want));
        assert_eq!(
            case["fields"].as_array().unwrap().len(),
            reference.fields.len()
        );
        let mut classes = BTreeSet::new();
        for (original, field) in case["fields"]
            .as_array()
            .unwrap()
            .iter()
            .zip(reference.fields)
        {
            assert_eq!(original.as_str().unwrap(), field.text);
            let findings = pii::detect(&field.text).unwrap();
            assert!(
                findings
                    .windows(2)
                    .all(|pair| pair[0].end_byte <= pair[1].start_byte)
            );
            let mut raw = Vec::new();
            for finding in findings {
                let start = finding.start_byte as usize;
                let end = finding.end_byte as usize;
                assert!(start < end && end <= field.text.len());
                assert!(field.text.is_char_boundary(start) && field.text.is_char_boundary(end));
                let class = match finding.kind {
                    Kind::Email => "EMAIL",
                    Kind::Ssn => "SSN",
                    Kind::CreditCard => "CREDIT_CARD",
                    Kind::Phone => "PHONE",
                    Kind::Iban => "IBAN",
                    Kind::Placeholder => field.text[start..end]
                        .trim_start_matches('[')
                        .trim_end_matches(']'),
                    other => panic!("unexpected corpus kind {other:?}"),
                };
                classes.insert(class.to_owned());
                if finding.kind != Kind::Placeholder {
                    raw.push(
                        serde_json::json!({"classes":[class],"start_byte":start,"end_byte":end}),
                    );
                }
            }
            assert_eq!(raw, field.spans, "{}", reference.name);
            let redacted = pii::redact(&field.text).unwrap();
            assert_eq!(redacted, field.redacted, "{}", reference.name);
            assert_eq!(
                pii::redact(&redacted).unwrap(),
                redacted,
                "{}",
                reference.name
            );
        }
        assert_eq!(
            classes.into_iter().collect::<Vec<_>>(),
            reference.want,
            "{}",
            reference.name
        );
    }
}

#[test]
fn secret_detection_masks_only_values_and_preserves_references() {
    let aws = format!("AKIA{}", "Q7L4KVXZ2NF5S3PW");
    let github = format!("ghp_{}", "zB38KqP7vTX9".repeat(3));
    let pem = format!(
        "-----BEGIN {}-----\n{}\n-----END {}-----",
        "PRIVATE KEY",
        "X".repeat(80),
        "PRIVATE KEY"
    );
    let input = format!("日本 {aws} {github}\n{pem}\napi_key = \"q8Zr4TmN2vX7pL1kW9sB\"");
    let masked = pii::redact(&input).unwrap();
    assert_eq!(
        masked,
        "日本 [AWS_KEY] [SECRET]\n[SECRET]\napi_key = \"[SECRET]\""
    );
    assert_eq!(pii::redact(&masked).unwrap(), masked);
    for text in [
        "api_key = $API_KEY",
        "api_key = ${API_KEY}",
        "reset your password from the settings page",
        "key AKIAIOSFODNN7EXAMPLE",
    ] {
        assert!(pii::detect(text).unwrap().is_empty());
    }
}

#[test]
fn unicode_folding_preserves_original_byte_ranges_and_masking_fixpoints() {
    // Explore source widths, compatibility expansions, removable characters,
    // normalized context, separator folds, trailing removals and match-at-EOF.
    for prefix in ["", "🙂 ", "東京 ", "e\u{301} "] {
        for (value, context, kind, replacement) in [
            ("jane\u{200b}.doe@example.com", "", Kind::Email, "[EMAIL]"),
            ("ﬃ@example.com", "", Kind::Email, "[EMAIL]"),
            ("℀@example.com", "", Kind::Email, "[EMAIL]"),
            ("１２３‑４５‑６７８９", "", Kind::Ssn, "[SSN]"),
            (
                "１２３\u{a0}４５\u{a0}６７８９",
                "ＳＳＮ: ",
                Kind::Ssn,
                "[SSN]",
            ),
            ("１２３４５６７８９", "social security ", Kind::Ssn, "[SSN]"),
            ("５５５‑１２３‑４５６７", "phone ", Kind::Phone, "[PHONE]"),
            (
                "+４４\u{202f}２０\u{202f}７９４６\u{202f}０９５８",
                "",
                Kind::Phone,
                "[PHONE]",
            ),
            (
                "ＧＢ８２\u{a0}ＷＥＳＴ\u{a0}１２３４\u{a0}５６９８\u{a0}７６５４\u{a0}３２",
                "",
                Kind::Iban,
                "[IBAN]",
            ),
            (
                "４１１１‑１１１１‑１１１１‑１１１１",
                "",
                Kind::CreditCard,
                "[CREDIT_CARD]",
            ),
            ("a@example.com\u{200d}", "", Kind::Email, "[EMAIL]"),
            ("ＡＫＩＡQ7L4KVXZ2NF5S3PW", "", Kind::AwsKey, "[AWS_KEY]"),
        ] {
            let head = format!("{prefix}{context}");
            let text = format!("{head}{value}");
            let findings = pii::detect(&text).unwrap();
            assert_eq!(findings.len(), 1, "{text}");
            assert_eq!(findings[0].kind, kind, "{text}");
            assert_eq!(findings[0].start_byte as usize, head.len(), "{text}");
            assert_eq!(findings[0].end_byte as usize, text.len(), "{text}");
            let redacted = pii::redact(&text).unwrap();
            assert_eq!(redacted, format!("{head}{replacement}"));
            assert_eq!(pii::redact(&redacted).unwrap(), redacted);
        }
    }
}

#[test]
fn boundaries_checksums_context_and_redaction_budgets_fail_safely() {
    for text in [
        "ref 555-123-4567",
        "order 123456789",
        "SSN 000 12 3456",
        "SSN 123 00 4567",
        "SSN 123456789x",
        "[EMAIL]+00000000",
        "DE89370400440532013001",
        "XX89370400440532013000",
        "DE89370400440532013000x",
        "DE89  370400440532013000",
        "phone[PERSON]555-123-4567",
        "+0000000000000000",
    ] {
        let findings = pii::detect(text).unwrap();
        assert!(
            findings
                .iter()
                .all(|finding| finding.kind == Kind::Placeholder),
            "{text}: {findings:?}"
        );
    }
    // Shrinking an email exposes a contextual phone in the next pass.
    let text = format!("phone {}@example.com 555-123-4567", "a".repeat(60));
    let masked = pii::redact(&text).unwrap();
    assert_eq!(masked, "phone [EMAIL] [PHONE]");
    assert_eq!(pii::redact(&masked).unwrap(), masked);
    let chain = format!(
        "phone {}@example.com {}",
        "a".repeat(60),
        "555-123-4567 ".repeat(30)
    );
    assert!(pii::redact(&chain).is_err());
    assert!(pii::detect(&"phone 555-123-4567! ".repeat(4097)).is_err());
}

#[test]
fn existing_history_reclassifies_legacy_fingerprints_once() {
    let home = tempfile::tempdir().unwrap();
    let source = home.path().join(".claude/projects/synthetic/session.jsonl");
    std::fs::create_dir_all(source.parent().unwrap()).unwrap();
    let transcript = include_str!("fixtures/claude.jsonl")
        .replace("jane@example.com", &format!("AKIA{}", "Q7L4KVXZ2NF5S3PW"))
        .replace("123-45-6789", "normal sentence");
    std::fs::write(source, transcript).unwrap();
    let scan = || {
        let output = std::process::Command::new(support::gentrail_bin())
            .args(["scan", "--home"])
            .arg(home.path())
            .args(["--as-of", "2026-02-01T00:00:00Z", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(scan()["claude"]["potential_pii_outputs"], 1);
    let connection = rusqlite::Connection::open(home.path().join(".gentrail/history.db")).unwrap();
    // Model an old detector's cached zero count without changing the source.
    connection
        .execute(
            "UPDATE sessions SET fingerprint='analysis-v0' || substr(fingerprint, instr(fingerprint, ':'))",
            [],
        )
        .unwrap();
    assert!(
        connection
            .execute("DELETE FROM findings WHERE kind=1", [])
            .unwrap()
            > 0
    );
    assert_eq!(scan()["claude"]["potential_pii_outputs"], 1);
    let revision: i64 = connection
        .query_row("SELECT max(revision) FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(scan()["claude"]["potential_pii_outputs"], 1);
    let reused: i64 = connection
        .query_row("SELECT max(revision) FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(revision, reused);
}

#[derive(serde::Deserialize)]
struct SharedIbanSuite {
    version: u32,
    cases: Vec<SharedIbanCase>,
}

#[derive(serde::Deserialize)]
struct SharedIbanCase {
    name: String,
    input: String,
    expected_matches: Vec<String>,
}

#[test]
fn shared_iban_conformance_matches_go_semantics() {
    let suite: SharedIbanSuite =
        serde_json::from_str(include_str!("fixtures/iban_conformance.json")).unwrap();
    assert_eq!(suite.version, 1);
    assert!(!suite.cases.is_empty());
    for case in suite.cases {
        let findings = pii::detect(&case.input).unwrap();
        let got: Vec<&str> = findings
            .iter()
            .filter(|finding| finding.kind == pii::Kind::Iban)
            .map(|finding| &case.input[finding.start_byte as usize..finding.end_byte as usize])
            .collect();
        let expected: Vec<&str> = case.expected_matches.iter().map(String::as_str).collect();
        assert_eq!(got, expected, "case {}", case.name);
    }
}
