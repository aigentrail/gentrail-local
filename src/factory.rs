//! Warp-Factory-inspired local workflow engine:
//! Definition-as-code (`factory.toml`), Scorers (`See`), Self-improvement (`Optimise`),
//! and Human Gates (`Control`).

use crate::analysis::Analysis;
use crate::report::format_count;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Lifecycle stages of a Gentrail improvement work item (inspired by Warp Blueprints).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Intake,
    Score,
    Synthesize,
    HumanReview,
    Apply,
    Verify,
}

/// Human checkpoint action when a gate triggers (inspired by Warp Gates).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateAction {
    Reassess,
    Pause,
    Notify,
    AskFirst,
    Block,
}

impl GateAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Reassess => "REASSESS",
            Self::Pause => "PAUSE",
            Self::Notify => "NOTIFY",
            Self::AskFirst => "ASK FIRST",
            Self::Block => "BLOCK",
        }
    }
}

/// Severity of a scored finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// Built-in or user-defined scorer rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScorerRule {
    pub id: String,
    pub name: String,
    pub metric: ScorerMetric,
    pub threshold: u64,
    pub gate: GateAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScorerMetric {
    ToolFailureStreaks,
    RapidAborts,
    TurnsWithFiftyPlusCalls,
    RepeatedToolApproaches,
    CorrectionTurns,
    RepeatedPrompts,
    TurnsWithThreePlusErrors,
    RiskyActions,
    SensitiveDataExposure,
    ToolFailureRate { tool: String, min_rate_pct: u8 },
    FailureCategory { category: String },
}

/// Local factory definition (loaded from `.gentrail/factory.toml` or `~/.gentrail/factory.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactoryConfig {
    #[serde(default = "default_scorers")]
    pub scorers: Vec<ScorerRule>,
}

impl Default for FactoryConfig {
    fn default() -> Self {
        Self {
            scorers: default_scorers(),
        }
    }
}

pub fn default_scorers() -> Vec<ScorerRule> {
    vec![
        ScorerRule {
            id: "consecutive-tool-failures".into(),
            name: "Three consecutive same-tool failures".into(),
            metric: ScorerMetric::ToolFailureStreaks,
            threshold: 1,
            gate: GateAction::Reassess,
            enabled: true,
        },
        ScorerRule {
            id: "rapid-user-aborts".into(),
            name: "Rapid user aborts".into(),
            metric: ScorerMetric::RapidAborts,
            threshold: 1,
            gate: GateAction::Pause,
            enabled: true,
        },
        ScorerRule {
            id: "excessive-tool-activity".into(),
            name: "Excessive tool activity (50+ calls/turn)".into(),
            metric: ScorerMetric::TurnsWithFiftyPlusCalls,
            threshold: 1,
            gate: GateAction::Notify,
            enabled: true,
        },
        ScorerRule {
            id: "repeated-tool-approaches".into(),
            name: "Repeated tool approach with changing args".into(),
            metric: ScorerMetric::RepeatedToolApproaches,
            threshold: 1,
            gate: GateAction::Pause,
            enabled: true,
        },
        ScorerRule {
            id: "user-corrections".into(),
            name: "User corrections & rework".into(),
            metric: ScorerMetric::CorrectionTurns,
            threshold: 1,
            gate: GateAction::AskFirst,
            enabled: true,
        },
        ScorerRule {
            id: "repeated-prompts".into(),
            name: "Repeated identical prompts".into(),
            metric: ScorerMetric::RepeatedPrompts,
            threshold: 1,
            gate: GateAction::AskFirst,
            enabled: true,
        },
        ScorerRule {
            id: "risky-actions".into(),
            name: "Risky shell & destructive actions".into(),
            metric: ScorerMetric::RiskyActions,
            threshold: 1,
            gate: GateAction::Block,
            enabled: true,
        },
        ScorerRule {
            id: "sensitive-data-exposure".into(),
            name: "Personal data & credential exposure".into(),
            metric: ScorerMetric::SensitiveDataExposure,
            threshold: 1,
            gate: GateAction::Block,
            enabled: true,
        },
        ScorerRule {
            id: "codemode-script-errors".into(),
            name: "Codemode script syntax & runtime errors".into(),
            metric: ScorerMetric::FailureCategory {
                category: "Codemode script errors".into(),
            },
            threshold: 3,
            gate: GateAction::Reassess,
            enabled: true,
        },
        ScorerRule {
            id: "ambiguous-edits".into(),
            name: "Ambiguous or nonmatching file edits".into(),
            metric: ScorerMetric::FailureCategory {
                category: "Ambiguous or nonmatching edits".into(),
            },
            threshold: 3,
            gate: GateAction::Reassess,
            enabled: true,
        },
        ScorerRule {
            id: "missing-paths".into(),
            name: "Reads targeting guessed or missing paths".into(),
            metric: ScorerMetric::FailureCategory {
                category: "Missing files or paths".into(),
            },
            threshold: 3,
            gate: GateAction::Notify,
            enabled: true,
        },
    ]
}

impl FactoryConfig {
    /// Load from `<project>/.gentrail/factory.json` or `<home>/.gentrail/factory.json`,
    /// falling back to `FactoryConfig::default()`.
    pub fn load(project_root: Option<&Path>, home: Option<&Path>) -> Self {
        for base in [project_root, home].into_iter().flatten() {
            let path = base.join(".gentrail").join("factory.json");
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(parsed) = serde_json::from_str::<Self>(&raw)
            {
                return parsed;
            }
        }
        Self::default()
    }
}

/// Result of running a single scorer against a scanned `Analysis`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScoredFinding {
    pub scorer_id: String,
    pub rule_name: String,
    pub signal_count: u64,
    pub signal_summary: String,
    pub severity: Severity,
    pub proposed_gate: GateAction,
}

/// Evaluate all enabled scorers in `config` against `analysis` (historical simulation).
pub fn score_analysis(analysis: &Analysis, config: &FactoryConfig) -> Vec<ScoredFinding> {
    let total = analysis.totals();
    let mut findings = Vec::new();
    for rule in &config.scorers {
        if !rule.enabled {
            continue;
        }
        let (count, summary) = match &rule.metric {
            ScorerMetric::ToolFailureStreaks => (
                total.frustration.tool_failure_streaks,
                format!(
                    "{} sequences · {} failed calls",
                    format_count(total.frustration.tool_failure_streaks),
                    format_count(total.failed_tool_calls)
                ),
            ),
            ScorerMetric::RapidAborts => (
                total.frustration.rapid_aborts,
                format!(
                    "{} occurrences",
                    format_count(total.frustration.rapid_aborts)
                ),
            ),
            ScorerMetric::TurnsWithFiftyPlusCalls => (
                total.turns_with_fifty_plus_calls,
                format!(
                    "{} turns exceeding 49 calls",
                    format_count(total.turns_with_fifty_plus_calls)
                ),
            ),
            ScorerMetric::RepeatedToolApproaches => (
                total.repeated_tool_approaches,
                format!("{} sequences", format_count(total.repeated_tool_approaches)),
            ),
            ScorerMetric::CorrectionTurns => (
                total.frustration.correction_turns,
                format!(
                    "{} corrections",
                    format_count(total.frustration.correction_turns)
                ),
            ),
            ScorerMetric::RepeatedPrompts => (
                total.frustration.repeated_prompts,
                format!(
                    "{} repeats",
                    format_count(total.frustration.repeated_prompts)
                ),
            ),
            ScorerMetric::TurnsWithThreePlusErrors => (
                total.turns_with_three_plus_errors,
                format!(
                    "{} turns with 3+ errors",
                    format_count(total.turns_with_three_plus_errors)
                ),
            ),
            ScorerMetric::RiskyActions => (
                total.potentially_risky_actions,
                format!(
                    "{} risky commands",
                    format_count(total.potentially_risky_actions)
                ),
            ),
            ScorerMetric::SensitiveDataExposure => (
                total.potential_pii_outputs,
                format!(
                    "{} potential leaks",
                    format_count(total.potential_pii_outputs)
                ),
            ),
            ScorerMetric::ToolFailureRate { tool, min_rate_pct } => {
                let stats = total.tool_stats.get(tool).cloned().unwrap_or_default();
                let pct = stats
                    .failures
                    .saturating_mul(100)
                    .checked_div(stats.calls)
                    .unwrap_or(0);
                if pct >= u64::from(*min_rate_pct) {
                    (
                        stats.failures,
                        format!(
                            "{} failures / {} calls ({pct}%)",
                            format_count(stats.failures),
                            format_count(stats.calls)
                        ),
                    )
                } else {
                    (0, String::new())
                }
            }
            ScorerMetric::FailureCategory { category } => {
                let n = total
                    .failure_categories
                    .get(category)
                    .copied()
                    .unwrap_or_default();
                (n, format!("{} occurrences", format_count(n)))
            }
        };
        if count >= rule.threshold {
            let severity = if count >= rule.threshold.saturating_mul(5).max(5) {
                Severity::High
            } else if count >= rule.threshold.saturating_mul(2).max(2) {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(ScoredFinding {
                scorer_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                signal_count: count,
                signal_summary: summary,
                severity,
                proposed_gate: rule.gate,
            });
        }
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.signal_count.cmp(&a.signal_count))
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Counts, Coverage, Report};
    use chrono::DateTime;

    #[hegel::test]
    fn scorer_severity_is_monotonic_and_respects_threshold(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let low = tc.draw(gs::integers::<u64>().min_value(0).max_value(20));
        let delta = tc.draw(gs::integers::<u64>().min_value(0).max_value(20));
        let high = low + delta;
        let threshold = tc.draw(gs::integers::<u64>().min_value(1).max_value(10));

        let config = FactoryConfig {
            scorers: vec![ScorerRule {
                id: "test-streak".into(),
                name: "Test streaks".into(),
                metric: ScorerMetric::ToolFailureStreaks,
                threshold,
                gate: GateAction::Reassess,
                enabled: true,
            }],
        };

        let make_analysis = |streaks: u64| {
            let mut claude = Counts::default();
            claude.frustration.tool_failure_streaks = streaks;
            Analysis::from(Report {
                schema_version: 1,
                window_start: DateTime::UNIX_EPOCH,
                window_end_exclusive: DateTime::UNIX_EPOCH,
                claude,
                codex: Counts::default(),
                pi: Counts::default(),
                omp: Counts::default(),
                agy: Counts::default(),
                coverage: Coverage::default(),
                diagnostics: Default::default(),
            })
        };

        let f_low = score_analysis(&make_analysis(low), &config);
        let f_high = score_analysis(&make_analysis(high), &config);

        assert_eq!(f_low.is_empty(), low < threshold);
        assert_eq!(f_high.is_empty(), high < threshold);
        if let (Some(a), Some(b)) = (f_low.first(), f_high.first()) {
            assert!(b.severity >= a.severity);
            assert!(b.signal_count >= a.signal_count);
        }
    }

    #[hegel::test]
    #[allow(clippy::unwrap_used)]
    fn factory_config_round_trips_through_json(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let threshold = tc.draw(gs::integers::<u64>().min_value(1).max_value(100));
        let enabled = tc.draw(gs::booleans());
        let config = FactoryConfig {
            scorers: vec![ScorerRule {
                id: "custom-rule".into(),
                name: "Custom scorer".into(),
                metric: ScorerMetric::TurnsWithFiftyPlusCalls,
                threshold,
                gate: GateAction::Pause,
                enabled,
            }],
        };
        let encoded = serde_json::to_string(&config).unwrap();
        let decoded: FactoryConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, config);
    }

    #[hegel::test]
    fn workflow_prompt_synthesizes_from_scored_telemetry_without_hardcoded_patterns(
        tc: hegel::TestCase,
    ) {
        use hegel::generators as gs;
        let failures = tc.draw(gs::integers::<u64>().min_value(1).max_value(50));
        let leaks = tc.draw(gs::integers::<u64>().min_value(1).max_value(50));
        let mut claude = Counts {
            tool_calls: failures + 10,
            failed_tool_calls: failures,
            potential_pii_outputs: leaks,
            ..Counts::default()
        };
        claude.tool_stats.insert(
            "Bash".into(),
            crate::report::ToolStats {
                calls: failures + 10,
                failures,
            },
        );
        claude.sampled_evidence.push(crate::report::EvidenceSample {
            category: "Missing files or paths".into(),
            tool: "Bash".into(),
            snippet: "No such file or directory".into(),
        });
        let analysis = Analysis::from(Report {
            schema_version: 1,
            window_start: DateTime::UNIX_EPOCH,
            window_end_exclusive: DateTime::UNIX_EPOCH,
            claude,
            codex: Counts::default(),
            pi: Counts::default(),
            omp: Counts::default(),
            agy: Counts::default(),
            coverage: Coverage::default(),
            diagnostics: Default::default(),
        });
        assert!(analysis.recommendations.is_empty());
        let prompt = crate::fix::workflow_prompt(&analysis, &crate::scope::Scope::User);
        assert!(prompt.contains("Tool failure breakdown:"));
        assert!(prompt.contains("Scored factory findings"));
        assert!(prompt.contains("Sampled failure excerpts (showing 1 of"));
        assert!(prompt.contains("Personal data & credential exposure"));
    }

    #[hegel::test]
    fn sampled_evidence_merge_never_exceeds_cap(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let a_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(20));
        let b_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(20));
        let mut a = Counts::default();
        let mut b = Counts::default();
        for i in 0..a_count {
            a.sampled_evidence.push(crate::report::EvidenceSample {
                category: "Other tool errors".into(),
                tool: "Bash".into(),
                snippet: format!("err-a-{i}"),
            });
        }
        for i in 0..b_count {
            b.sampled_evidence.push(crate::report::EvidenceSample {
                category: "Other tool errors".into(),
                tool: "Edit".into(),
                snippet: format!("err-b-{i}"),
            });
        }
        a.merge(&b);
        assert!(a.sampled_evidence.len() <= crate::report::SAMPLED_EVIDENCE_MAX.max(a_count));
        if a_count <= crate::report::SAMPLED_EVIDENCE_MAX {
            assert_eq!(
                a.sampled_evidence.len(),
                (a_count + b_count).min(crate::report::SAMPLED_EVIDENCE_MAX)
            );
        }
    }

    #[hegel::test]
    fn custom_tool_failure_rate_scorer_triggers_iff_rate_and_threshold_met(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let calls = tc.draw(gs::integers::<u64>().min_value(1).max_value(100));
        let failures = tc.draw(gs::integers::<u64>().min_value(0).max_value(calls));
        let min_rate_pct = tc.draw(gs::integers::<u8>().min_value(1).max_value(100));
        let threshold = tc.draw(gs::integers::<u64>().min_value(1).max_value(20));

        let config = FactoryConfig {
            scorers: vec![ScorerRule {
                id: "bash-rate".into(),
                name: "High Bash failure rate".into(),
                metric: ScorerMetric::ToolFailureRate {
                    tool: "Bash".into(),
                    min_rate_pct,
                },
                threshold,
                gate: GateAction::Reassess,
                enabled: true,
            }],
        };
        let mut claude = Counts::default();
        claude
            .tool_stats
            .insert("Bash".into(), crate::report::ToolStats { calls, failures });
        let analysis = Analysis::from(Report {
            schema_version: 1,
            window_start: DateTime::UNIX_EPOCH,
            window_end_exclusive: DateTime::UNIX_EPOCH,
            claude,
            codex: Counts::default(),
            pi: Counts::default(),
            omp: Counts::default(),
            agy: Counts::default(),
            coverage: Coverage::default(),
            diagnostics: Default::default(),
        });
        let findings = score_analysis(&analysis, &config);
        let expected = (failures * 100 / calls) >= u64::from(min_rate_pct) && failures >= threshold;
        assert_eq!(!findings.is_empty(), expected);
    }
}
