pub mod activity;
mod agy;
mod agy_database;
mod agy_proto;
mod agy_proto_stream;
pub mod analysis;
mod artifact;
pub mod backup;
pub mod cel;
pub mod connect;
pub mod credstore;
pub mod diagnostics;
pub mod doctor;
pub mod dst;
pub mod error_classifier;
pub mod factory;
pub mod feedback;
pub mod fix;
pub mod frustration;
mod go_regex;
pub mod guard;
pub mod harness;
pub mod history;
pub mod hook;
mod hook_files;
pub mod hooks;
mod iban_validator_gen;
mod impact;
pub mod legacy;
pub(crate) mod llm_scan;
pub mod mcp;
pub mod model_prices;
mod network;
pub mod pii;
mod pii_normalize;
mod pii_numbers;
mod pii_secrets;
mod preferences;
pub mod presidio;
mod protection;
mod recommendation_state;
mod records;
pub mod replay;
pub mod report;
pub mod saas;
pub mod scan;
pub mod scope;
pub mod session_guard;
mod sqlite_snapshot;
pub mod structures;
mod test_rule;
pub mod tui;
pub mod update;
pub mod usage;

/// Version for people, with the exact build unless this is a release, such as
/// `0.8.12 (nightly 0123456)`. Servers and update checks get the plain version.
pub const VERSION: &str = env!("GENTRAIL_VERSION");

#[cfg(test)]
fn test_home() -> std::io::Result<tempfile::TempDir> {
    // The write guards reject symlinked ancestors, including macOS /var.
    tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
}
