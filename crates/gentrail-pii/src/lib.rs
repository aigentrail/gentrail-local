//! Bounded local detection and typed-placeholder redaction for PII and secrets.

mod detect;
mod iban_validator_gen;
mod normalize;
mod numbers;
pub mod sanitize;
mod secrets;

pub(crate) use detect::PLACEHOLDER;
pub use detect::{
    FINDINGS_MAX, Finding, Kind, RECORD_BYTES_MAX, TEXT_BYTES_MAX, contains_pii,
    contains_pii_reader, detect, has_combined_signal, merge_findings, redact, redact_findings,
};
pub use sanitize::{
    CODEX_ARG_KEYS, cached_regex, sanitize_arg_string, sanitize_tool_args,
    sanitize_tool_args_from_reader,
};
