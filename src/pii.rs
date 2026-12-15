//! Bounded local detection and typed-placeholder redaction. Not a full Go detector port.
//! Covers ASCII emails, dashed SSNs, Luhn card groups and known placeholders.
//! Does not cover Unicode normalization, contextual undashed SSNs, IBAN,
//! telephone numbers, or Go's vendored secret rules.

use std::sync::LazyLock;

use regex::Regex;

pub const TEXT_BYTES_MAX: usize = 1 << 20;
const FINDINGS_MAX: u32 = 4096;

// Static patterns are program invariants, never caller-provided expressions.
#[allow(clippy::expect_used)]
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[(?:AADHAAR|AWS_KEY|CREDIT_CARD|DRIVERS_LICENSE|EMAIL|GSTIN|IBAN|IFSC|LOCATION|PAN|PASSPORT|PERSON|PHONE|SECRET|SSN|UPI)\]")
        .expect("static placeholder pattern")
});
#[allow(clippy::expect_used)]
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").expect("static email pattern")
});
#[allow(clippy::expect_used)]
static SSN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]{3}-[0-9]{2}-[0-9]{4}").expect("static SSN pattern"));
#[allow(clippy::expect_used)]
static DIGIT_RUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9](?:[ -]?[0-9])*").expect("static digit pattern"));

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Email,
    Ssn,
    CreditCard,
    Placeholder,
    Mixed,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub kind: Kind,
    pub start_byte: u32,
    pub end_byte: u32,
}

pub(crate) fn contains_pii(text: &str) -> Result<bool, String> {
    // Transcript parsers admit larger outputs than the interactive text tools.
    if text.len() > crate::scan::RECORD_BYTES_MAX {
        return Err("local PII analysis limit exceeded".into());
    }
    Ok(!detect_text(text)?.is_empty())
}

pub fn detect(text: &str) -> Result<Vec<Finding>, String> {
    if text.len() > TEXT_BYTES_MAX {
        return Err("local PII analysis limit exceeded".into());
    }
    detect_text(text)
}

fn detect_text(text: &str) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for placeholder in PLACEHOLDER.find_iter(text) {
        push_finding(&mut findings, Kind::Placeholder, placeholder.range())?;
    }
    for email in EMAIL.find_iter(text) {
        let domain = email
            .as_str()
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(
            domain.as_str(),
            "bmp"
                | "css"
                | "csv"
                | "gif"
                | "htm"
                | "html"
                | "ico"
                | "jpeg"
                | "jpg"
                | "js"
                | "json"
                | "jsx"
                | "md"
                | "pdf"
                | "png"
                | "py"
                | "svg"
                | "tif"
                | "tiff"
                | "toml"
                | "ts"
                | "tsx"
                | "txt"
                | "webp"
                | "xml"
                | "yaml"
                | "yml"
        ) {
            push_finding(&mut findings, Kind::Email, email.range())?;
        }
    }
    for ssn in SSN.find_iter(text) {
        let token = ssn.as_str();
        let before = text[..ssn.start()].chars().next_back();
        let after = text[ssn.end()..].chars().next();
        let isolated = [before, after].into_iter().all(|character| {
            !character
                .is_some_and(|character| character.is_ascii_alphanumeric() || character == '-')
        });
        if isolated
            && !matches!(&token[..3], "000" | "666")
            && !token.starts_with('9')
            && &token[4..6] != "00"
            && &token[7..] != "0000"
        {
            push_finding(&mut findings, Kind::Ssn, ssn.range())?;
        }
    }
    for run in DIGIT_RUN.find_iter(text) {
        // Groups are borrowed slices. At most 19 digits are inspected per start.
        let groups: Vec<(usize, &str)> = run
            .as_str()
            .split([' ', '-'])
            .scan(0, |offset, group| {
                let start = *offset;
                *offset += group.len() + 1;
                Some((start, group))
            })
            .collect();
        let mut first = 0;
        while first < groups.len() {
            let mut digits = Vec::with_capacity(19);
            let mut last_match = None;
            for (index, (_, group)) in groups.iter().enumerate().skip(first) {
                if digits.len() + group.len() > 19 {
                    break;
                }
                digits.extend_from_slice(group.as_bytes());
                if digits.len() >= 13 && valid_card(&digits) {
                    last_match = Some(index);
                }
            }
            if let Some(last) = last_match {
                let start = run.start() + groups[first].0;
                let end = run.start() + groups[last].0 + groups[last].1.len();
                push_finding(&mut findings, Kind::CreditCard, start..end)?;
                first = last + 1;
            } else {
                first += 1;
            }
        }
    }
    findings
        .sort_unstable_by_key(|finding| (finding.start_byte, std::cmp::Reverse(finding.end_byte)));
    let mut merged: Vec<Finding> = Vec::new();
    for finding in findings {
        if let Some(previous) = merged.last_mut()
            && finding.start_byte < previous.end_byte
        {
            if finding.end_byte > previous.end_byte {
                previous.end_byte = finding.end_byte;
                previous.kind = Kind::Mixed;
            }
        } else {
            merged.push(finding);
        }
    }
    Ok(merged)
}

pub fn redact(text: &str) -> Result<String, String> {
    let findings = detect(text)?;
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0;
    for finding in findings {
        let start = finding.start_byte as usize;
        let end = finding.end_byte as usize;
        debug_assert!(cursor <= start && start < end && end <= text.len());
        output.push_str(&text[cursor..start]);
        output.push_str(match finding.kind {
            Kind::Email => "[EMAIL]",
            Kind::Ssn => "[SSN]",
            Kind::CreditCard => "[CREDIT_CARD]",
            Kind::Placeholder => &text[start..end],
            Kind::Mixed => "[SECRET]",
        });
        cursor = end;
    }
    output.push_str(&text[cursor..]);
    Ok(output)
}

fn push_finding(
    findings: &mut Vec<Finding>,
    kind: Kind,
    range: std::ops::Range<usize>,
) -> Result<(), String> {
    if findings.len() >= FINDINGS_MAX as usize {
        return Err("local PII analysis limit exceeded".into());
    }
    debug_assert!(range.start < range.end && range.end <= crate::scan::RECORD_BYTES_MAX);
    findings.push(Finding {
        kind,
        start_byte: range.start as u32,
        end_byte: range.end as u32,
    });
    Ok(())
}

fn valid_card(digits: &[u8]) -> bool {
    debug_assert!((13..=19).contains(&digits.len()));
    if !(b'2'..=b'6').contains(&digits[0]) || digits.iter().all(|digit| *digit == digits[0]) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(index, digit)| {
            let mut digit = u32::from(*digit - b'0');
            if index % 2 == 1 {
                digit *= 2;
                if digit > 9 {
                    digit -= 9;
                }
            }
            digit
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn shared_go_corpus_supported_scope() {
        let corpus: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/pii_conformance.json")).unwrap();
        for placeholder in corpus["placeholders"].as_object().unwrap().values() {
            assert_eq!(contains_pii(placeholder.as_str().unwrap()), Ok(true));
        }
        // Explicit supported cases. Unselected cases are not a parity claim.
        let names = [
            "no pii",
            "no fields",
            "across fields, sorted and deduped",
            "placeholders survive redaction",
            "card placeholder",
            "aws key placeholder",
            "lowercase placeholder is not a placeholder",
            "raw email",
            "retina asset name is not an email",
            "dashed ssn",
            "nine digits without ssn context",
            "impossible ssn area 000",
            "impossible ssn area 9xx",
            "part number shaped like ssn",
            "raw visa",
            "spaced visa",
            "dashed visa",
            "card glued to a word",
            "card followed by short digit group",
            "two cards separated by a space",
            "non-luhn 16 digits is not a card",
            "all zero run is not a card",
            "luhn-valid number starting with 1 is not a card",
            "long numeric id is not a card",
        ];
        for name in names {
            let case = corpus["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["name"] == name)
                .expect("shared case must exist");
            let detected = case["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| contains_pii(field.as_str().unwrap()).unwrap());
            assert_eq!(
                detected,
                !case["want"].as_array().unwrap().is_empty(),
                "{name}"
            );
        }
    }

    #[test]
    fn detector_scope_and_bounds() {
        for text in [
            "a@example.com",
            "123-45-6789",
            "4111 1111 1111 1111",
            "[PHONE]",
        ] {
            assert_eq!(contains_pii(text), Ok(true), "{text}");
        }
        for text in [
            "src@project.ts",
            "000-45-6789",
            "x123-45-6789",
            "4111111111111112",
            "hello",
        ] {
            assert_eq!(contains_pii(text), Ok(false), "{text}");
        }
        assert!(detect(&"x".repeat(TEXT_BYTES_MAX + 1)).is_err());
        assert!(contains_pii(&"x".repeat(crate::scan::RECORD_BYTES_MAX + 1)).is_err());
        assert!(contains_pii(&"[EMAIL] ".repeat(4096)).is_ok());
        assert!(contains_pii(&"[EMAIL] ".repeat(4097)).is_err());
    }
}
