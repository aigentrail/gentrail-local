//! Local offline agent transcript scanner, guardrails, SaaS sync, and TUI.

pub use ::engine::{
    VERSION, analysis, diagnostics, dst, error_classifier, factory, frustration, harness, history,
    model_prices, presidio, report, scan, scope, structures, usage, workspace_suggestions,
};
pub use ::guard::{
    activity, backup, connect, doctor, feedback, fix, guard, hook, hooks, legacy, mcp, protection,
    replay, session_guard, status_line, test_rule, update,
};
pub use ::pii;
pub use ::predicate as cel;
pub use ::saas::{credstore, saas};
pub use ::tui;
