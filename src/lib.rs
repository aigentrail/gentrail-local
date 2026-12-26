//! Local offline agent transcript scanner, guardrails, SaaS sync, and TUI.

pub use gentrail_cel as cel;
pub use gentrail_core::{
    VERSION, analysis, diagnostics, dst, error_classifier, factory, frustration, harness, history,
    model_prices, presidio, report, scan, scope, structures, usage, workspace_suggestions,
};
pub use gentrail_guard::{
    activity, backup, connect, doctor, feedback, fix, guard, hook, hooks, legacy, mcp, protection,
    replay, session_guard, status_line, test_rule, update,
};
pub use gentrail_pii as pii;
pub use gentrail_saas::{credstore, saas};
pub use gentrail_tui as tui;
