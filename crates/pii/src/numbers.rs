use std::sync::LazyLock;

use regex::Regex;

use crate::iban_validator_gen::{iban_checksum_valid, iban_country_length};
use crate::normalize::NormalizedText;
use crate::{Finding, Kind};

#[expect(clippy::expect_used, reason = "static regex")]
static SSN_DASHED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]{3}-[0-9]{2}-[0-9]{4}").expect("static SSN pattern"));
#[expect(clippy::expect_used, reason = "static regex")]
static SSN_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9]{3} [0-9]{2} [0-9]{4}|[0-9]{9}").expect("static SSN pattern")
});
#[expect(clippy::expect_used, reason = "static regex")]
static PHONE_INTERNATIONAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\+[0-9][0-9 ().-]{6,22}[0-9]").expect("static phone pattern"));
#[expect(clippy::expect_used, reason = "static regex")]
static PHONE_NATIONAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\(?[0-9]{3}\)?[ .-]?[0-9]{3}[ .-][0-9]{4}").expect("static phone pattern")
});

pub(crate) fn detect(
    text: &NormalizedText<'_>,
    has_iban: bool,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    if !text.numeric_spans().is_empty() {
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
                        "phone", "tel", "call", "mobile", "cell", "fax", "sms", "whatsapp",
                        "text me", "contact",
                    ],
                )
            {
                text.push_finding(findings, Kind::Phone, span)?;
            }
        }
    }
    if has_iban {
        detect_ibans(text, findings)?;
    }
    Ok(())
}

fn valid_ssn(value: &str) -> bool {
    let mut digits = [0u8; 9];
    let mut len = 0usize;
    for b in value.bytes() {
        if b.is_ascii_digit() && len < digits.len() {
            digits[len] = b;
            len += 1;
        }
    }
    debug_assert_eq!(len, 9);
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
        let Some(length) = iban_country_length(&text.text[start..start + 2]) else {
            continue;
        };
        let mut compact = [0u8; 34];
        if length > compact.len() {
            continue;
        }
        let mut compact_len = 0usize;
        let mut end = start;
        for index in start..bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_uppercase() || byte.is_ascii_digit() {
                compact[compact_len] = byte;
                compact_len += 1;
                end = index + 1;
                if compact_len == length {
                    break;
                }
            } else if byte != b' ' || index == start || bytes[index - 1] == b' ' {
                break;
            }
        }
        if compact_len == length
            && !text.alphanumeric_at(end)
            && iban_checksum_valid(&compact[..compact_len])
        {
            text.push_finding(findings, Kind::Iban, start..end)?;
        }
    }
    Ok(())
}
