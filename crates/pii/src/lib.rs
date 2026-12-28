//! Bounded local detection and typed-placeholder redaction for PII and secrets.

mod decision;
mod detect;
mod iban_validator_gen;
mod normalize;
mod numbers;
pub mod sanitize;
mod secrets;

pub use decision::sanitize_decision_args;
pub(crate) use detect::PLACEHOLDER;
pub use detect::{
    FINDINGS_MAX, Finding, Kind, Match, RECORD_BYTES_MAX, TEXT_BYTES_MAX, contains_pii, detect,
    has_combined_signal, match_reader, match_text, merge_findings, redact, redact_findings,
};
pub use sanitize::{
    CODEX_ARG_KEYS, cached_regex, sanitize_arg_string, sanitize_tool_args,
    sanitize_tool_args_from_reader, sanitize_tool_args_from_slice,
};
