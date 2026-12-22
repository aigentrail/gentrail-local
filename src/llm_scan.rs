//! Harness-powered deep scan: feeds a compact, deterministic evidence packet
//! from the local pre-scan to the user's selected agent harness and parses
//! structured JSON recommendations back into `Analysis`.

use crate::analysis::{Analysis, Recommendation, State};
use crate::fix::{Agent, InstalledAgent};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const LLM_SCAN_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(serde::Deserialize)]
struct RawRecommendation {
    id: String,
    title: String,
    #[serde(default = "default_agent")]
    agent: String,
    #[serde(default)]
    count: u64,
    #[serde(default)]
    sessions: u32,
    action: String,
}

fn default_agent() -> String {
    "all".to_owned()
}

/// Build a compact, structured evidence packet (~4-8 KB) from the local
/// deterministic pre-scan so the user's harness can synthesize specific,
/// high-signal recommendations in seconds rather than crawling gigabytes.
pub(crate) fn build_evidence_packet(analysis: &Analysis, home: &Path) -> String {
    let mut out = String::with_capacity(4096);
    let total = analysis.report.totals();
    out.push_str("# Gentrail 30-Day Pre-Scan Evidence Packet\n\n");
    out.push_str("## Totals\n");
    out.push_str(&format!(
        "- Tasks: {}, Tool calls: {}, Failed: {} ({:.1}%)\n",
        total.tasks,
        total.tool_calls,
        total.failed_tool_calls,
        if total.tool_calls > 0 {
            (total.failed_tool_calls as f64 / total.tool_calls as f64) * 100.0
        } else {
            0.0
        }
    ));
    out.push_str(&format!(
        "- Friction: {} correction turns, {} repeated prompts, {} rapid aborts, {} failure streaks\n",
        total.frustration.correction_turns,
        total.frustration.repeated_prompts,
        total.frustration.rapid_aborts,
        total.frustration.tool_failure_streaks
    ));

    out.push_str("\n## Sessions by Agent\n");
    for (agent, sessions) in &analysis.sessions_by_agent {
        if *sessions > 0 {
            out.push_str(&format!("- {agent:?}: {sessions} sessions\n"));
        }
    }

    if !total.tool_stats.is_empty() {
        let mut tools: Vec<_> = total.tool_stats.iter().collect();
        tools.sort_by(|a, b| {
            b.1.failures
                .cmp(&a.1.failures)
                .then_with(|| b.1.calls.cmp(&a.1.calls))
        });
        out.push_str("\n## Top Tools (calls / failures)\n");
        for (name, stats) in tools.into_iter().take(15) {
            out.push_str(&format!(
                "- {name}: {} calls, {} failures\n",
                stats.calls, stats.failures
            ));
        }
    }

    if !total.failure_categories.is_empty() {
        let mut cats: Vec<_> = total.failure_categories.iter().collect();
        cats.sort_by(|a, b| b.1.cmp(a.1));
        out.push_str("\n## Failure Categories\n");
        for (cat, count) in cats.into_iter().take(10) {
            out.push_str(&format!("- {cat}: {count}\n"));
        }
    }

    if !analysis.recommendations.is_empty() {
        out.push_str("\n## Deterministic Signals Detected\n");
        for rec in analysis.recommendations.iter().take(12) {
            out.push_str(&format!(
                "- [{}] {}: {} ({} matches, {} sessions)\n",
                rec.agent, rec.id, rec.title, rec.count, rec.sessions
            ));
        }
    }

    // Check installed hook configs for stale /tmp or debug paths.
    let hook_findings = inspect_hook_configs(home);
    if !hook_findings.is_empty() {
        out.push_str("\n## Installed Hook Config Anomalies\n");
        for finding in hook_findings {
            out.push_str(&format!("- {finding}\n"));
        }
    }

    out.push_str(
        "\n## Task\n\
        Using the evidence above (and you may inspect local AGENTS.md / skill / hook files read-only if helpful), \
        return ONLY a valid JSON array of 5 to 8 concrete, high-impact recommendations to improve the user's \
        agent harness, tools, AGENTS.md, skills, or hooks. Be specific: name exact tools, error patterns, \
        files, or commands. No generic platitudes.\n\n\
        Required JSON schema (output ONLY the JSON array, no surrounding prose):\n\
        ```json\n\
        [\n\
          {\n\
            \"id\": \"short-kebab-id\",\n\
            \"title\": \"Specific actionable title (max 68 chars)\",\n\
            \"agent\": \"pi\",\n\
            \"count\": 52,\n\
            \"sessions\": 13,\n\
            \"action\": \"Concrete fix with exact tool/file/flag/AGENTS.md change\"\n\
          }\n\
        ]\n\
        ```\n",
    );
    out
}

fn inspect_hook_configs(home: &Path) -> Vec<String> {
    let mut findings = Vec::new();
    let candidates = [
        home.join(".config/pi/extensions/gentrail-local-user.js"),
        home.join(".config/claude/settings.json"),
        home.join(".claude/settings.json"),
    ];
    for path in candidates {
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        if content.contains("/tmp/") || content.contains("/target/debug/") {
            findings.push(format!(
                "{} references a temporary or debug binary path (/tmp or target/debug)",
                path.display()
            ));
        }
    }
    findings
}

/// Extract a JSON array from LLM output (tolerating markdown code fences).
pub(crate) fn parse_recommendations(raw: &str) -> Result<Vec<Recommendation>, String> {
    let trimmed = raw.trim();
    let json_slice = if let Some(start) = trimmed.find('[')
        && let Some(end) = trimmed.rfind(']')
        && end > start
    {
        &trimmed[start..=end]
    } else {
        return Err("no JSON array found in harness response".into());
    };
    let parsed: Vec<RawRecommendation> = serde_json::from_str(json_slice)
        .map_err(|e| format!("invalid recommendation JSON: {e}"))?;
    let mut recs = Vec::new();
    for item in parsed.into_iter().take(10) {
        let title = item.title.trim().to_owned();
        let action = item.action.trim().to_owned();
        if title.is_empty() || action.is_empty() {
            continue;
        }
        let clean_id: String = item
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        recs.push(Recommendation {
            id: format!("llm-{}", clean_id.trim_matches('-')),
            title,
            agent: item.agent.trim().to_owned(),
            count: item.count.max(1),
            sessions: item.sessions.max(1),
            evidence: Vec::new(),
            action,
            state: State::Open,
        });
    }
    if recs.is_empty() {
        return Err("harness returned zero valid recommendations".into());
    }
    Ok(recs)
}

/// Invoke the user's selected harness with the compact evidence packet and
/// enrich `analysis.recommendations` with its structured findings.
pub(crate) fn enrich_with_harness(
    analysis: &mut Analysis,
    installed: &InstalledAgent,
    home: &Path,
    cancelled: &AtomicBool,
) -> Result<usize, String> {
    if cancelled.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let prompt = build_evidence_packet(analysis, home);
    let mut cmd = Command::new(&installed.executable);
    let use_stdin = match installed.agent {
        Agent::Pi => {
            cmd.args([
                "-p",
                "--no-session",
                "--no-extensions",
                "--no-mcp",
                "--tools",
                "read,grep,find,ls",
                &prompt,
            ]);
            false
        }
        Agent::Claude => {
            cmd.args([
                "--print",
                "--no-session-persistence",
                "--strict-mcp-config",
                "--settings",
                r#"{"disableAllHooks":true}"#,
                "--permission-mode",
                "dontAsk",
                "--tools",
                "Read,Grep,Glob",
                "--allowedTools",
                "Read,Grep,Glob",
                &prompt,
            ]);
            false
        }
        Agent::Omp => {
            cmd.env("PI_AUTO_QA", "0").args([
                "--print",
                "--no-session",
                "--no-extensions",
                "--no-title",
                "--no-prewalk",
                "--tools",
                "read,grep,glob",
                &prompt,
            ]);
            false
        }
        Agent::Codex => {
            cmd.args([
                "exec",
                "--ephemeral",
                "--skip-git-repo-check",
                "--sandbox",
                "read-only",
                "-c",
                "mcp_servers={}",
                "-c",
                r#"web_search="disabled""#,
                "--disable",
                "hooks",
                "--disable",
                "plugins",
                "-",
            ]);
            true
        }
        Agent::Agy => {
            cmd.args(["--mode", "plan", "-p", &prompt]);
            false
        }
    };
    cmd.stdin(if use_stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", installed.agent.label()))?;
    if use_stdin && let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(prompt.as_bytes());
    }

    let deadline = Instant::now() + LLM_SCAN_TIMEOUT;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("cancelled".into());
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("harness scan timed out".into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("wait failed: {e}")),
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed to read harness output: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{} exited with {}",
            installed.agent.label(),
            output.status
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let llm_recs = parse_recommendations(&stdout)?;
    let count = llm_recs.len();
    // Put LLM recommendations first, keeping deterministic signals below as fallback context.
    let mut combined = llm_recs;
    combined.append(&mut analysis.recommendations);
    analysis.recommendations = combined;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_recommendations_strips_fences_and_normalizes_ids() -> Result<(), String> {
        let raw = r#"
Here are the findings:
```json
[
  {
    "id": "Monitor Schema Mismatch!",
    "title": "Fix monitor tool argument schema",
    "agent": "pi",
    "count": 189,
    "sessions": 12,
    "action": "Use discriminated union for monitor read/run/status arguments."
  }
]
```
"#;
        let recs = parse_recommendations(raw)?;
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].id, "llm-monitor-schema-mismatch");
        assert_eq!(recs[0].title, "Fix monitor tool argument schema");
        assert_eq!(recs[0].count, 189);
        assert_eq!(recs[0].sessions, 12);
        Ok(())
    }
}
