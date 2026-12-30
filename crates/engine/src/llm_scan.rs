//! Harness-powered deep scan: feeds a compact, deterministic evidence packet
//! from the local pre-scan to the user's selected agent harness and parses
//! structured JSON recommendations back into `Analysis`.

use crate::agent::InstalledAgent;
use crate::analysis::{Analysis, Recommendation, State};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The IDs of the suggestions that an agent wrote start with this.
pub const ID_PREFIX: &str = "llm-";
const LLM_SCAN_TIMEOUT: Duration = Duration::from_secs(300);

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
    #[serde(default)]
    artifact_kind: Option<String>,
    action: String,
}

fn default_agent() -> String {
    "all".to_owned()
}

/// Build a compact, structured evidence packet (~4-8 KB) from the local
/// deterministic pre-scan so the user's harness can synthesize specific,
/// high-signal recommendations in seconds rather than crawling gigabytes.
pub fn build_evidence_packet(analysis: &Analysis, home: &Path) -> String {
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
        "- Friction: your messages after a failed call: {}, {} repeated prompts, {} rapid aborts, {} failure streaks\n",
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

    // Structured read-only config diagnostics (hook anomalies + instruction files).
    let diag = crate::diagnostics::ConfigDiagnostics::collect(home);
    if !diag.hook_anomalies.is_empty() {
        out.push_str("\n## Installed Hook Config Anomalies\n");
        for anomaly in &diag.hook_anomalies {
            out.push_str(&format!(
                "- [{}] {} ({}): {}\n",
                anomaly.code, anomaly.harness, anomaly.path, anomaly.message
            ));
        }
    }
    if !diag.instruction_files.is_empty() {
        out.push_str("\n## Existing Instruction Files (check before recommending new rules)\n");
        for file in &diag.instruction_files {
            out.push_str(&format!("- {file}\n"));
        }
    }

    out.push_str("\n## Session & Config Paths on This Machine (inspect freely)\n");
    if let Ok(registry) = crate::harness::HarnessRegistry::load(home) {
        for spec in registry.all() {
            for rel in &spec.sessions.roots {
                let p = home.join(rel);
                if p.exists() {
                    out.push_str(&format!("- {} ({})\n", p.display(), spec.label));
                }
            }
            if let Some(hook) = &spec.hooks {
                let p = home.join(&hook.config_path);
                if p.exists() {
                    out.push_str(&format!("- {} ({} hook)\n", p.display(), spec.label));
                }
            }
        }
    }

    out.push_str(
        "\n## Task\n\
        Use the pre-scan index above as a head start AND inspect the actual session logs, \
        tool errors, user messages after failures, AGENTS.md, skills, and hook configs freely — do not \
        rely only on the summary counts above. Find the highest-leverage improvements to the user's \
        harness, tools, AGENTS.md, skills, or hooks.\n\
        IMPORTANT: Compare recurring failures against the existing instruction files listed above. \
        If guidance for a failure pattern already exists in AGENTS.md/CLAUDE.md/skills, do NOT \
        recommend adding another paragraph of instructions — instead recommend a concrete tool-schema, \
        hook, or workflow fix that makes the mistake harder to repeat.\n\
        Rank findings in priority order: 1) Safety/PII exposure, 2) Cost/spend waste, 3) Tooling efficiency. \
        Lead each finding with what the agent did, how often it happened, and the concrete impact before the fix.\n\
        Route each finding to the highest-leverage artifact_kind (never default to more prose when a stronger fix exists):\n\
        - \"cel_rule\": Safety/PII or destructive commands (include a CEL condition verifiable with `gentrail replay`)\n\
        - \"tool_or_hook_fix\": Repeated tool-schema, environment (`nix develop`), or stale hook failures\n\
        - \"skill_md\": Repeated multi-step workflows worth packaging as a reusable SKILL.md playbook\n\
        - \"agents_md_diff\": Missing project conventions ONLY when not already present in existing instruction files\n\
        Return ONLY a valid JSON array of concrete, high-impact recommendations. \
        Be specific: name exact tools, error messages, files, counts, and commands.\n\n\
        Required JSON schema (output ONLY the JSON array, no surrounding prose):\n\
        ```json\n\
        [\n\
          {\n\
            \"id\": \"short-kebab-id\",\n\
            \"title\": \"Problem + impact first (max 68 chars)\",\n\
            \"agent\": \"pi\",\n\
            \"artifact_kind\": \"cel_rule|tool_or_hook_fix|skill_md|agents_md_diff\",\n\
            \"count\": 52,\n\
            \"sessions\": 13,\n\
            \"action\": \"Concrete fix with exact tool/file/CEL/SKILL.md diff\"\n\
          }\n\
        ]\n\
        ```\n",
    );
    out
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
        let badge = match item.artifact_kind.as_deref() {
            Some("cel_rule") => "[CEL rule] ",
            Some("tool_or_hook_fix") => "[Tool/Hook fix] ",
            Some("skill_md") => "[SKILL.md] ",
            Some("agents_md_diff") => "[AGENTS.md] ",
            _ => "",
        };
        recs.push(Recommendation {
            id: format!("{ID_PREFIX}{}", clean_id.trim_matches('-')),
            title,
            agent: item.agent.trim().to_owned(),
            count: item.count.max(1),
            sessions: item.sessions.max(1),
            evidence: Vec::new(),
            action: format!("{badge}{action}"),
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
pub fn enrich_with_harness(
    analysis: &mut Analysis,
    installed: &InstalledAgent,
    home: &Path,
    cancelled: &AtomicBool,
) -> Result<usize, String> {
    if cancelled.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let prompt = build_evidence_packet(analysis, home);
    let registry = crate::harness::HarnessRegistry::load(home)
        .unwrap_or_else(|_| crate::harness::HarnessRegistry::builtins());
    let (cmd, use_stdin) = if let Some(spec) = registry.get(installed.agent.name()) {
        spec.invoke_command(&installed.executable, &prompt)
    } else {
        let mut c = Command::new(&installed.executable);
        c.arg(&prompt);
        (c, false)
    };
    let output = harness_output(
        cmd,
        use_stdin.then_some(prompt),
        installed.agent.label(),
        cancelled,
    )?;
    let llm_recs = parse_recommendations(&output)?;
    let count = llm_recs.len();
    analysis.recommendations = llm_recs;
    Ok(count)
}

/// What the harness writes to stdout until it exits.
fn harness_output(
    mut cmd: Command,
    input: Option<String>,
    label: &str,
    cancelled: &AtomicBool,
) -> Result<String, String> {
    let mut child = cmd
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {label}: {e}"))?;
    // Both pipes hold little. An agent that fills one waits until it is read,
    // so waiting for its exit first would block both sides.
    if let Some(input) = input
        && let Some(mut stdin) = child.stdin.take()
    {
        std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    }
    let mut stdout = child.stdout.take().ok_or("missing harness output")?;
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout.read_to_end(&mut output).map(|_| output)
    });

    let deadline = Instant::now() + LLM_SCAN_TIMEOUT;
    let status = loop {
        if cancelled.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("cancelled".into());
        }
        match child.try_wait() {
            Ok(Some(status)) if reader.is_finished() => break status,
            Ok(_) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("harness scan timed out".into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("wait failed: {e}")),
        }
    };

    if !status.success() {
        return Err(format!("{label} exited with {status}"));
    }
    let output = reader
        .join()
        .map_err(|_| "failed to read harness output".to_owned())?
        .map_err(|e| format!("failed to read harness output: {e}"))?;
    Ok(String::from_utf8_lossy(&output).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Integration: strips markdown fences and normalizes IDs from LLM recommendation JSON.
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

    #[cfg(unix)]
    // Regression: an agent that writes more than a pipe holds must be read while
    // it runs. The scan waited for its exit, and the agent for the reader.
    #[test]
    fn long_harness_output_does_not_block_the_scan() -> Result<(), String> {
        let long = "one line of a prompt or an answer\n".repeat(10_000);
        let started = Instant::now();
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            stop.store(true, Ordering::Relaxed);
        });
        let output = harness_output(Command::new("cat"), Some(long.clone()), "cat", &cancelled);
        assert!(output? == long, "after {:?}", started.elapsed());
        Ok(())
    }
}
