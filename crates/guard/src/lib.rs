//! Runtime agent hooks, protection modes, session guardrails, rule replay, remediation,
//! and local CLI operations.

pub mod activity;
pub mod backup;
pub mod check_result;
pub mod connect;
pub mod doctor;
pub mod feedback;
pub mod fix;
pub mod guard;
pub mod hook;
pub mod hooks;
pub mod legacy;
pub mod mcp;
mod network;
pub mod protection;
pub mod replay;
mod rule_engine;
pub mod session_guard;
pub mod status_line;
pub mod test_rule;
pub mod update;
