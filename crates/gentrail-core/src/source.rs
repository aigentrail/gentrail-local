//! Shared leaf identifiers, formatting, and plan-limit wire types.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Claude,
    Codex,
    Pi,
    Omp,
    Agy,
}

impl Source {
    pub const ALL: [Source; 5] = [Self::Claude, Self::Codex, Self::Omp, Self::Pi, Self::Agy];

    pub fn identity(self) -> (&'static str, &'static str) {
        match self {
            Self::Claude => ("claude", "Claude Code"),
            Self::Codex => ("codex", "Codex"),
            Self::Pi => ("pi", "pi"),
            Self::Omp => ("omp", "omp"),
            Self::Agy => ("agy", "Antigravity"),
        }
    }
}

pub const AGENT_COUNT: usize = Source::ALL.len();

/// What an agent recorded about a plan limit at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanLimit {
    pub plan: Option<String>,
    pub limit: Option<String>,
    pub recorded_at: DateTime<Utc>,
    pub windows: Vec<LimitWindow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitWindow {
    pub window_minutes: Option<u64>,
    pub used_basis_points: u64,
    pub resets_at: Option<DateTime<Utc>>,
}

pub fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut formatted = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            formatted.push(',');
        }
        formatted.push(digit);
    }
    formatted
}

pub(crate) fn serialize_timestamp<S: serde::Serializer>(
    timestamp: &DateTime<Utc>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    // Go's RFC3339Nano omits trailing fractional zeros, not just groups of three.
    let formatted = timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let fraction_trimmed = formatted.trim_end_matches('Z').trim_end_matches('0');
    serializer.serialize_str(&format!("{}Z", fraction_trimmed.trim_end_matches('.')))
}

pub(crate) const NAME_CHARS_MAX: usize = 64;

/// A name as plain text on one line, shortened.
pub fn plain_name(name: &str) -> String {
    // Characters that are invisible or change the direction of the text.
    let hidden = |c: char| {
        matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}'
            | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
    };
    let mut plain = String::new();
    let mut length = 0;
    let mut space = false;
    for c in name.chars() {
        if c.is_whitespace() || c.is_control() {
            space = !plain.is_empty();
            continue;
        }
        if hidden(c) {
            continue;
        }
        if length + usize::from(space) >= NAME_CHARS_MAX {
            plain.push('…');
            break;
        }
        if space {
            plain.push(' ');
            length += 1;
            space = false;
        }
        plain.push(c);
        length += 1;
    }
    plain
}

pub(crate) fn is_opaque_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
    if trimmed.len() < 16 {
        return false;
    }
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    let has_sep = trimmed.bytes().any(|b| b == b'-' || b == b'_');
    has_alpha && (has_digit || has_sep)
}
