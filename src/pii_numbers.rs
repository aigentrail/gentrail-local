use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::pii::{Finding, Kind};
use crate::pii_normalize::NormalizedText;

#[allow(clippy::expect_used)]
static SSN_DASHED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]{3}-[0-9]{2}-[0-9]{4}").expect("static SSN pattern"));
#[allow(clippy::expect_used)]
static SSN_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9]{3} [0-9]{2} [0-9]{4}|[0-9]{9}").expect("static SSN pattern")
});
#[allow(clippy::expect_used)]
static PHONE_INTERNATIONAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\+[0-9][0-9 ().-]{6,22}[0-9]").expect("static phone pattern"));
#[allow(clippy::expect_used)]
static PHONE_NATIONAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\(?[0-9]{3}\)?[ .-]?[0-9]{3}[ .-][0-9]{4}").expect("static phone pattern")
});

#[derive(serde::Deserialize)]
struct IBANRegistry {
    length_by_country: BTreeMap<String, usize>,
}

// Same vendored country lengths and provenance as the Go detector, no lookup.
#[allow(clippy::expect_used)]
static IBAN_LENGTHS: LazyLock<BTreeMap<String, usize>> = LazyLock::new(|| {
    let registry: IBANRegistry =
        serde_json::from_str(include_str!("../tests/fixtures/iban_registry.json"))
            .expect("vendored IBAN registry");
    assert!(!registry.length_by_country.is_empty());
    assert!(
        registry
            .length_by_country
            .iter()
            .all(|(country, length)| country.len() == 2
                && country.bytes().all(|byte| byte.is_ascii_uppercase())
                && (15..=34).contains(length))
    );
    registry.length_by_country
});

pub(crate) fn detect(text: &NormalizedText<'_>, findings: &mut Vec<Finding>) -> Result<(), String> {
    for span in text.numeric_matches(&SSN_DASHED) {
        if text.isolated(&span) && valid_ssn(&text.text[span.clone()]) {
            text.push_finding(findings, Kind::Ssn, span)?;
        }
    }
    for span in text.numeric_matches(&SSN_CONTEXT) {
        if text.isolated(&span)
            && text.context_before(span.start, &["ssn", "social security", "ss#", "ss #"])
            && valid_ssn(&text.text[span.clone()])
        {
            text.push_finding(findings, Kind::Ssn, span)?;
        }
    }
    for span in text.numeric_matches(&PHONE_INTERNATIONAL) {
        let digits = text.text[span.clone()]
            .bytes()
            .filter(u8::is_ascii_digit)
            .count();
        if !span
            .start
            .checked_sub(1)
            .is_some_and(|index| text.alphanumeric_at(index))
            && !text.digit_at(span.end)
            && (8..=15).contains(&digits)
        {
            text.push_finding(findings, Kind::Phone, span)?;
        }
    }
    for span in text.numeric_matches(&PHONE_NATIONAL) {
        if text.isolated(&span)
            && text.context_before(
                span.start,
                &[
                    "phone", "tel", "call", "mobile", "cell", "fax", "sms", "whatsapp", "text me",
                    "contact",
                ],
            )
        {
            text.push_finding(findings, Kind::Phone, span)?;
        }
    }
    detect_ibans(text, findings)
}

fn valid_ssn(value: &str) -> bool {
    let digits: Vec<_> = value.bytes().filter(u8::is_ascii_digit).collect();
    debug_assert_eq!(digits.len(), 9);
    !matches!(&digits[..3], b"000" | b"666")
        && digits[0] != b'9'
        && &digits[3..5] != b"00"
        && &digits[5..] != b"0000"
}

fn detect_ibans(text: &NormalizedText<'_>, findings: &mut Vec<Finding>) -> Result<(), String> {
    let bytes = text.text.as_bytes();
    for start in 0..bytes.len().saturating_sub(3) {
        if !bytes[start..start + 2].iter().all(u8::is_ascii_uppercase)
            || !bytes[start + 2..start + 4].iter().all(u8::is_ascii_digit)
            || start
                .checked_sub(1)
                .is_some_and(|index| text.alphanumeric_at(index))
        {
            continue;
        }
        // Country bytes are proven ASCII, so these are UTF-8 boundaries.
        let Some(&length) = IBAN_LENGTHS.get(&text.text[start..start + 2]) else {
            continue;
        };
        let mut compact = Vec::with_capacity(length);
        let mut end = start;
        for index in start..bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_uppercase() || byte.is_ascii_digit() {
                compact.push(byte);
                end = index + 1;
                if compact.len() == length {
                    break;
                }
            } else if byte != b' ' || index == start || bytes[index - 1] == b' ' {
                break;
            }
        }
        if compact.len() == length && !text.alphanumeric_at(end) && iban_checksum(&compact) {
            text.push_finding(findings, Kind::Iban, start..end)?;
        }
    }
    Ok(())
}

fn iban_checksum(compact: &[u8]) -> bool {
    debug_assert!((15..=34).contains(&compact.len()));
    let mut remainder = 0_u32;
    for byte in compact[4..].iter().chain(&compact[..4]) {
        remainder = if byte.is_ascii_digit() {
            (remainder * 10 + u32::from(byte - b'0')) % 97
        } else {
            debug_assert!(byte.is_ascii_uppercase());
            (remainder * 100 + u32::from(byte - b'A') + 10) % 97
        };
    }
    remainder == 1
}
