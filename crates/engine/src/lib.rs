//! Offline agent transcript discovery and parsing, local SQLite history, and scan analysis.

pub mod about;
pub mod agent;
#[doc(hidden)]
pub mod agy;
#[doc(hidden)]
pub mod agy_database;
mod agy_proto;
mod agy_proto_stream;
mod agy_usage;
pub mod analysis;
#[doc(hidden)]
pub mod artifact;
#[doc(hidden)]
pub mod codex_rollout;
pub mod comparison;
#[doc(hidden)]
pub mod compressed;
mod copies;
pub mod diagnostics;
pub mod dst;
mod events;
pub mod factory;
pub mod findings;
pub mod frustration;
pub mod harness;
pub mod history;
#[doc(hidden)]
pub mod hook_files;
#[doc(hidden)]
pub mod impact;
#[doc(hidden)]
pub mod llm_scan;
pub mod model_prices;
#[doc(hidden)]
pub mod plan_limits;
#[doc(hidden)]
pub mod preferences;
pub mod presidio;
mod priced_late;
pub mod problem_changes;
#[doc(hidden)]
pub mod recommendation_state;
#[doc(hidden)]
pub mod records;
pub mod repeats;
pub mod report;
pub mod result_size;
pub mod risk;
pub mod savings;
pub mod scan;
pub mod scope;
mod sequence;
#[doc(hidden)]
pub mod shell;
mod side_check;
mod source;
mod sqlite_snapshot;
pub mod structures;
mod taxonomy;
#[doc(hidden)]
pub mod test_output;
#[doc(hidden)]
pub mod test_signal;
mod tokens;
mod transcript_files;
pub mod usage;
pub mod verification;
pub mod workspace_suggestions;

/// Version for people, with the exact build unless this is a release, such as
/// `0.8.12 (nightly 0123456)`. Servers and update checks get the plain version.
pub const VERSION: &str = env!("GENTRAIL_VERSION");

#[doc(hidden)]
pub use hook_files::test_home;
pub use pii;
pub use predicate as cel;
#[doc(hidden)]
pub use transcript_files::DEPTH_MAX as SESSION_FOLDERS_MAX;
