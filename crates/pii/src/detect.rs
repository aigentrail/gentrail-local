use std::sync::LazyLock;

use crate::normalize::NormalizedText;
use regex::Regex;

pub const RECORD_BYTES_MAX: usize = 16 << 20;
pub const TEXT_BYTES_MAX: usize = 1 << 20;
pub const FINDINGS_MAX: u32 = 4096;

// Static patterns are program invariants, never caller-provided expressions.
#[expect(clippy::expect_used, reason = "static regex")]
pub(crate) static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[(?:AADHAAR|AWS_KEY|CREDIT_CARD|DATE_TIME|DRIVERS_LICENSE|EMAIL|GSTIN|IBAN|IFSC|LOCATION|ORGANIZATION|PAN|PASSPORT|PERSON|PHONE|SECRET|SSN|UPI)\]")
        .expect("static placeholder pattern")
});
#[expect(clippy::expect_used, reason = "static regex")]
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").expect("static email pattern")
});
#[expect(clippy::expect_used, reason = "static regex")]
static DIGIT_RUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9](?:[ -]?[0-9])*").expect("static digit pattern"));

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    AwsKey,
    Secret,
    Email,
    Ssn,
    CreditCard,
    Phone,
    Iban,
    Placeholder,
    Mixed,
    Person,
    Location,
    DateTime,
    Organization,
    Entity,
}

impl Kind {
    /// The key in JSON output, the same as the serialized form.
    pub fn id(self) -> &'static str {
        match self {
            Self::AwsKey => "aws_key",
            Self::Secret => "secret",
            Self::Email => "email",
            Self::Ssn => "ssn",
            Self::CreditCard => "credit_card",
            Self::Phone => "phone",
            Self::Iban => "iban",
            Self::Placeholder => "placeholder",
            Self::Mixed => "mixed",
            Self::Person => "person",
            Self::Location => "location",
            Self::DateTime => "date_time",
            Self::Organization => "organization",
            Self::Entity => "entity",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub kind: Kind,
    pub start_byte: u32,
    pub end_byte: u32,
}

/// Whether a text has a match, and of which kind. Never the matched text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    None,
    /// `Kind::Mixed` when the matches are of more than one kind.
    Kind(Kind),
    /// There is a match, but its kind isn't known.
    Unknown,
}

impl Match {
    pub fn of(findings: &[Finding]) -> Self {
        let Some(first) = findings.first() else {
            return Self::None;
        };
        let same = findings.iter().all(|finding| finding.kind == first.kind);
        Self::Kind(if same { first.kind } else { Kind::Mixed })
    }
}

pub fn contains_pii(text: &str) -> Result<bool, String> {
    Ok(match_text(text)? != Match::None)
}

pub fn match_text(text: &str) -> Result<Match, String> {
    // Transcript parsers admit larger outputs than the interactive text tools.
    if text.len() > crate::RECORD_BYTES_MAX {
        return Err("local PII analysis limit exceeded".into());
    }
    Ok(Match::of(&detect_text(text)?))
}

/// Stream-scan arbitrarily large UTF-8 text for PII in fixed overlapping
/// windows without loading the full payload into RAM. It stops at the first
/// match, and a window can cut a value short, so the kind is known only when the
/// first window holds the whole text. Returns `None` if it isn't UTF-8.
pub fn match_reader(reader: &mut impl std::io::Read) -> Result<Option<Match>, String> {
    const WINDOW_BYTES: usize = 65_536;
    const OVERLAP_BYTES: usize = 4_096;

    let mut buf = Vec::with_capacity(WINDOW_BYTES);
    let mut scratch = [0_u8; 8192];
    let mut first = true;
    loop {
        let mut eof = false;
        while buf.len() < WINDOW_BYTES {
            let want = (WINDOW_BYTES - buf.len()).min(scratch.len());
            let n = match reader.read(&mut scratch[..want]) {
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("local PII stream read failed".into()),
            };
            if n == 0 {
                eof = true;
                break;
            }
            buf.extend_from_slice(&scratch[..n]);
        }
        if buf.is_empty() {
            return Ok(Some(Match::None));
        }
        let valid_len = match std::str::from_utf8(&buf) {
            Ok(s) => s.len(),
            Err(err) if err.error_len().is_none() && !eof => err.valid_up_to(),
            Err(_) => return Ok(None),
        };
        if valid_len > 0 {
            let text = std::str::from_utf8(&buf[..valid_len])
                .map_err(|_| "invalid UTF-8 in local PII stream".to_owned())?;
            match detect_text(text) {
                Ok(findings) if findings.is_empty() => {}
                Ok(findings) if first && eof => return Ok(Some(Match::of(&findings))),
                Ok(_) | Err(_) => return Ok(Some(Match::Unknown)),
            }
        }
        if eof {
            return Ok(Some(Match::None));
        }
        first = false;
        let mut keep_from = valid_len.saturating_sub(OVERLAP_BYTES);
        while keep_from < valid_len && (buf[keep_from] & 0xc0) == 0x80 {
            keep_from += 1;
        }
        if keep_from == 0 {
            return Ok(None);
        }
        buf.drain(..keep_from);
    }
}

pub fn detect(text: &str) -> Result<Vec<Finding>, String> {
    if text.len() > TEXT_BYTES_MAX {
        return Err("local PII analysis limit exceeded".into());
    }
    detect_text(text)
}

fn detect_text(original: &str) -> Result<Vec<Finding>, String> {
    // Fast path for benign ASCII inputs (most live hook calls and clean logs):
    // compute the ASCII prefilter signals once and skip normalization, regexes,
    // and cold Gitleaks loading when no detector can possibly match.
    let ascii_scan = if original.is_ascii() {
        let raw = original.as_bytes();
        let has_bracket = memchr::memchr(b'[', raw).is_some();
        let has_at = memchr::memchr(b'@', raw).is_some();
        let digit_count = raw.iter().filter(|b| b.is_ascii_digit()).count();
        let has_iban = digit_count >= 2 && has_iban_prefix(raw);
        if !has_bracket
            && !has_at
            && digit_count < 8
            && !has_iban
            && !crate::secrets::has_fast_keyword_hit(raw)
        {
            return Ok(Vec::new());
        }
        Some((has_bracket, has_at, digit_count, has_iban))
    } else {
        None
    };
    let mut normalized = NormalizedText::new(original, ascii_scan.map(|s| s.0))?;
    let mut findings = Vec::new();
    for range in normalized.placeholders() {
        normalized.push_finding(&mut findings, Kind::Placeholder, range.clone())?;
    }
    crate::secrets::detect(&normalized, &mut findings)?;
    let has_at = ascii_scan.map_or_else(
        || memchr::memchr(b'@', normalized.text.as_bytes()).is_some(),
        |s| s.1,
    );
    if has_at {
        for email in EMAIL.find_iter(normalized.text.as_ref()) {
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
                normalized.push_finding(&mut findings, Kind::Email, email.range())?;
            }
        }
    }
    let (digit_count, has_iban) = match ascii_scan {
        Some((_, _, digits, iban)) => (digits, iban),
        None => {
            let bytes = normalized.text.as_bytes();
            let digits = bytes.iter().filter(|b| b.is_ascii_digit()).count();
            (digits, digits >= 2 && has_iban_prefix(bytes))
        }
    };
    if digit_count < 8 && !has_iban {
        return Ok(merge_findings(findings));
    }
    if digit_count >= 8 {
        normalized.compute_numeric_spans();
    }
    crate::numbers::detect(&normalized, has_iban, &mut findings)?;
    if digit_count < 13 || normalized.numeric_spans().is_empty() {
        return Ok(merge_findings(findings));
    }
    let text = normalized.text.as_ref();
    for run in normalized.numeric_matches(&DIGIT_RUN) {
        // Groups are borrowed slices. At most 19 digits are inspected per start.
        let groups: Vec<(usize, &str)> = text[run.clone()]
            .split([' ', '-'])
            .scan(0, |offset, group| {
                let start = *offset;
                *offset += group.len() + 1;
                Some((start, group))
            })
            .collect();
        let mut first = 0;
        while first < groups.len() {
            let mut digits = [0u8; 19];
            let mut digits_len = 0usize;
            let mut last_match = None;
            for (index, (_, group)) in groups.iter().enumerate().skip(first) {
                if digits_len + group.len() > digits.len() {
                    break;
                }
                digits[digits_len..digits_len + group.len()].copy_from_slice(group.as_bytes());
                digits_len += group.len();
                if digits_len >= 13 && valid_card(&digits[..digits_len]) {
                    last_match = Some(index);
                }
            }
            if let Some(last) = last_match {
                let start = run.start + groups[first].0;
                let end = run.start + groups[last].0 + groups[last].1.len();
                normalized.push_finding(&mut findings, Kind::CreditCard, start..end)?;
                first = last + 1;
            } else {
                first += 1;
            }
        }
    }
    Ok(merge_findings(findings))
}

pub fn merge_findings(mut findings: Vec<Finding>) -> Vec<Finding> {
    // Rust kinds win exact-span ties, independent of the server's result order.
    findings.sort_unstable_by_key(|finding| {
        (
            finding.start_byte,
            std::cmp::Reverse(finding.end_byte),
            finding.kind,
        )
    });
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
    debug_assert!(
        merged
            .windows(2)
            .all(|pair| pair[0].end_byte <= pair[1].start_byte)
    );
    merged
}

pub fn has_combined_signal(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let has_identifier = detect(text)
        .map(|f| {
            f.iter()
                .any(|item| matches!(item.kind, Kind::Email | Kind::Phone))
        })
        .unwrap_or(false)
        || lower.contains("order #")
        || lower.contains("order_id")
        || lower.contains("order number")
        || lower.contains("customer_id")
        || lower.contains("invoice #");
    if !has_identifier {
        return false;
    }
    lower.contains("postcode")
        || lower.contains("postal code")
        || lower.contains("zip code")
        || lower.contains("confidential")
        || lower.contains("restricted")
        || lower.contains("payroll")
        || lower.contains("salary")
        || lower.contains("home address")
}

pub fn redact(text: &str) -> Result<String, String> {
    redact_cow(std::borrow::Cow::Borrowed(text))
}

pub(crate) fn redact_cow(text: std::borrow::Cow<'_, str>) -> Result<String, String> {
    let findings = detect(&text)?;
    if findings.iter().all(|f| f.kind == Kind::Placeholder) {
        return Ok(text.into_owned());
    }
    let mut output = redact_findings(&text, &findings);
    // Shortening a value may bring a context word into another token's window.
    // Match Go's four-pass budget, but fail rather than return a non-fixpoint.
    for _ in 1..4 {
        let findings = detect(&output)?;
        if findings.iter().all(|f| f.kind == Kind::Placeholder) {
            return Ok(output);
        }
        let next = redact_findings(&output, &findings);
        if next == output {
            return Ok(output);
        }
        output = next;
    }
    let findings = detect(&output)?;
    if !findings.iter().all(|f| f.kind == Kind::Placeholder)
        && redact_findings(&output, &findings) != output
    {
        return Err("local PII redaction did not stabilize within its limit".into());
    }
    Ok(output)
}

pub fn redact_findings(text: &str, findings: &[Finding]) -> String {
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
            Kind::Iban => "[IBAN]",
            Kind::Placeholder => &text[start..end],
            Kind::AwsKey => "[AWS_KEY]",
            Kind::Secret | Kind::Mixed | Kind::Entity => "[SECRET]",
            Kind::Person => "[PERSON]",
            Kind::Location => "[LOCATION]",
            Kind::Phone => "[PHONE]",
            Kind::DateTime => "[DATE_TIME]",
            Kind::Organization => "[ORGANIZATION]",
        });
        cursor = end;
    }
    output.push_str(&text[cursor..]);
    output
}

fn has_iban_prefix(bytes: &[u8]) -> bool {
    bytes.len() >= 15
        && bytes.windows(4).any(|w| {
            w[0].is_ascii_uppercase()
                && w[1].is_ascii_uppercase()
                && w[2].is_ascii_digit()
                && w[3].is_ascii_digit()
        })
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
#[hegel::test]
fn transcript_detection_respects_finding_limits(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let count = tc.draw(
        gs::integers::<u32>()
            .min_value(FINDINGS_MAX - 2)
            .max_value(FINDINGS_MAX + 2),
    );
    let result = contains_pii(&"[EMAIL] ".repeat(count as usize));
    if count > FINDINGS_MAX {
        assert!(result.is_err());
    } else {
        assert_eq!(result, Ok(true));
    }
}

#[cfg(test)]
#[hegel::test]
#[allow(clippy::unwrap_used)]
fn streaming_pii_reader_handles_window_and_utf8_boundaries(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let prefix_len = tc.draw(gs::integers::<usize>().min_value(65_520).max_value(65_550));
    let has_pii = tc.draw(gs::booleans());
    let multibyte = tc.draw(gs::sampled_from(vec!["a", "é", "日", "🚀"]));
    let mut payload = "x".repeat(prefix_len);
    payload.push_str(multibyte);
    if has_pii {
        payload.push_str(" boundary.user@example.com ");
    } else {
        payload.push_str(" clean output tail ");
    }
    payload.push_str(&"y".repeat(4096));
    let mut cursor = std::io::Cursor::new(payload.as_bytes());
    let expected = if has_pii { Match::Unknown } else { Match::None };
    assert_eq!(match_reader(&mut cursor), Ok(Some(expected)));
}

#[cfg(test)]
#[hegel::test]
fn a_match_has_one_kind_or_is_mixed(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let parts = [
        ("jane@example.com", Kind::Email),
        ("[PHONE]", Kind::Placeholder),
        ("4111 1111 1111 1111", Kind::CreditCard),
    ];
    let picks = tc.draw(gs::vecs(gs::integers::<usize>().max_value(2)).max_size(4));
    let text: Vec<_> = picks.iter().map(|&pick| parts[pick].0).collect();
    let text = text.join(" and then ");
    let expected = match picks.first() {
        None => Match::None,
        Some(&first) if picks.iter().all(|&pick| pick == first) => Match::Kind(parts[first].1),
        Some(_) => Match::Kind(Kind::Mixed),
    };
    assert_eq!(match_text(&text), Ok(expected));
    assert_eq!(match_reader(&mut text.as_bytes()), Ok(Some(expected)));
    assert_eq!(match_reader(&mut b"caf\xc3".as_slice()), Ok(None));
}
