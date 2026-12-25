//! Voluntary, redacted support and feedback bundle shared by
//! `gentrail feedback` (CLI / agent) and the TUI Connect menu.

use crate::doctor;
use gentrail_core::{analysis, scan, scope::Scope};
use serde_json::{Value, json};
use std::path::Path;

/// Build a redacted feedback bundle JSON containing doctor checks, scan
/// summary, coverage, recommendations, and environment metadata — with zero
/// raw transcripts or secrets.
pub fn build_bundle(home: &Path, scope: &Scope, note: Option<&str>) -> Result<Value, String> {
    let end = scan::window_end(None)?;
    let result = analysis::scan(home, end, scope)?;
    let doctor_report = doctor::run(home, scope, false);

    let rules_path = home.join(".config/gentrail/rules.json");
    let local_rules_count = std::fs::read_to_string(&rules_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("rules").and_then(Value::as_array).map(Vec::len))
        .unwrap_or(0);

    Ok(json!({
        "schema_version": "1",
        "gentrail_version": gentrail_core::VERSION,
        "environment": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "scope": scope.name(),
        "doctor": doctor_report,
        "summary": result.summary_json(),
        "local_rules_count": local_rules_count,
        "recommendations": result.recommendations.iter().map(|r| json!({
            "id": r.id,
            "title": r.title,
            "agent": r.agent,
            "count": r.count,
            "sessions": r.sessions,
        })).collect::<Vec<_>>(),
        "tester_feedback": {
            "was_this_useful": "",
            "would_you_buy_it": "",
            "want_saas_version": "",
            "notes": note.unwrap_or("")
        }
    }))
}
