//! Local behavioral signals, not a diagnosis of emotion or policy violations.
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct FrustrationSignals {
    pub correction_turns: u64,
    pub repeated_prompts: u64,
    pub rapid_aborts: u64,
    pub tool_failure_streaks: u64,
}

impl FrustrationSignals {
    pub fn total(&self) -> u64 {
        self.correction_turns
            .saturating_add(self.repeated_prompts)
            .saturating_add(self.rapid_aborts)
            .saturating_add(self.tool_failure_streaks)
    }

    pub fn merge(&mut self, other: &Self) {
        self.correction_turns += other.correction_turns;
        self.repeated_prompts += other.repeated_prompts;
        self.rapid_aborts += other.rapid_aborts;
        self.tool_failure_streaks += other.tool_failure_streaks;
    }

    fn features(&self) -> [f64; 4] {
        [
            self.correction_turns as f64,
            self.repeated_prompts as f64,
            self.rapid_aborts as f64,
            self.tool_failure_streaks as f64,
        ]
    }
}

/// Optional local scoring backend. Scores are uncalibrated, not probabilities.
/// Text is an optional transient borrow for future embedding backends. Never
/// retain it or perform I/O. Scans currently use signals only, with no model.
pub trait FrustrationScorer {
    fn score(&self, signals: &FrustrationSignals, text: Option<&str>) -> Option<f64>;
}

/// Vendored-weight integration point. Default is disabled, not a pretend model.
/// A future tiny CPU/embedding backend can implement the same trait.
#[derive(Default)]
pub struct LinearScorer {
    parameters: Option<([f64; 4], f64)>,
}

impl LinearScorer {
    /// Feature order: corrections, repetitions, rapid aborts, failure streaks.
    pub fn from_weights(weights: [f64; 4], bias: f64) -> Result<Self, String> {
        if !bias.is_finite() || weights.iter().any(|weight| !weight.is_finite()) {
            return Err("frustration weights must be finite".into());
        }
        Ok(Self {
            parameters: Some((weights, bias)),
        })
    }
}

impl FrustrationScorer for LinearScorer {
    fn score(&self, signals: &FrustrationSignals, _text: Option<&str>) -> Option<f64> {
        let (weights, bias) = self.parameters?;
        let score = weights
            .into_iter()
            .zip(signals.features())
            .fold(bias, |score, (weight, feature)| score + weight * feature);
        score.is_finite().then_some(score)
    }
}

#[derive(Default)]
pub(crate) struct SessionSignals {
    previous_prompt: Option<[u8; 32]>,
    prompt_time: Option<DateTime<Utc>>,
    failures: u32,
}

impl SessionSignals {
    pub(crate) fn prompt(
        &mut self,
        text: &str,
        timestamp: DateTime<Utc>,
        signals: &mut FrustrationSignals,
    ) {
        if text.trim().is_empty() {
            return;
        }
        // Hash the complete normalized prompt. Never retain text or compare a
        // truncated prefix, which could equate unrelated long prompts.
        let mut digest = Sha256::new();
        for word in text.split_whitespace() {
            digest.update(word.to_ascii_lowercase().as_bytes());
            digest.update([0]);
        }
        let signature: [u8; 32] = digest.finalize().into();
        if self.previous_prompt == Some(signature) {
            signals.repeated_prompts += 1;
        }
        self.previous_prompt = Some(signature);
        self.prompt_time = Some(timestamp);
        let trimmed = text.trim();
        let lower: String = trimmed
            .chars()
            .take(512)
            .collect::<String>()
            .to_ascii_lowercase();
        let prefix_match = [
            "no,",
            "no.",
            "no!",
            "that's wrong",
            "that is wrong",
            "not what i",
            "i asked",
            "i said",
            "you misunderstood",
            "please stop",
            "stop doing",
            "don't do",
            "do not do",
            "actually,",
            "wait,",
            "wrong ",
        ]
        .iter()
        .any(|phrase| lower.starts_with(phrase));
        let cue_match = trimmed.chars().count() <= 500
            && [
                "instead of",
                "revert",
                "undo that",
                "wrong file",
                "still failing",
                "still broken",
                "already told you",
                "stop opening",
                "stuck in a loop",
                "why did you",
                "don't touch",
                "do not touch",
                "keep the existing",
                "you broke",
                "not what i",
                "that's not",
                "thats not",
                "why paused",
                "stop stopping",
                "keep going",
                "don't stop",
                "dont stop",
            ]
            .iter()
            .any(|cue| lower.contains(cue));
        if prefix_match || cue_match {
            signals.correction_turns += 1;
        }
    }

    pub(crate) fn abort(&mut self, timestamp: DateTime<Utc>, signals: &mut FrustrationSignals) {
        if let Some(start) = self.prompt_time.take() {
            let elapsed = timestamp.signed_duration_since(start);
            if elapsed >= chrono::Duration::zero() && elapsed <= chrono::Duration::seconds(10) {
                signals.rapid_aborts += 1;
            }
        }
        self.failures = 0;
    }

    pub(crate) fn outcome(&mut self, failed: bool, signals: &mut FrustrationSignals) {
        self.failures = if failed {
            self.failures.saturating_add(1)
        } else {
            0
        };
        if self.failures == 3 {
            signals.tool_failure_streaks += 1;
        }
    }
}

pub(crate) fn is_internal_advisor_message(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("<system-reminder>")
        || trimmed.starts_with("<SYSTEM_MESSAGE>")
        || trimmed.starts_with("<local-command-")
        || trimmed.starts_with("<command-name>")
        || trimmed.starts_with("[Request interrupted by user")
        || trimmed.starts_with("This session is being continued from a previous conversation")
        || trimmed.starts_with(
            "Caveat: The messages below were generated by the user while running local commands",
        )
}

pub(crate) fn classify_failure(output: &str) -> &'static str {
    let lower = output.to_ascii_lowercase();
    if lower.contains("no such file or directory")
        || lower.contains("enoent")
        || lower.contains("cannot find")
        || lower.contains("file not found")
        || lower.contains("does not exist")
        || lower.contains("path not found")
    {
        "Missing files or paths"
    } else if lower.contains("accessibility")
        || lower.contains("applescript")
        || lower.contains("desktop")
        || lower.contains("window not found")
        || lower.contains("ui element")
        || lower.contains("osascript")
        || lower.contains("powerpoint")
        || lower.contains("click failed")
    {
        "Desktop automation issues"
    } else if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline exceeded")
        || lower.contains("etimedout")
    {
        "Timeout-related errors"
    } else if lower.contains("script error:")
        || lower.contains("no tool calls were made")
        || lower.contains("syntaxerror:")
        || lower.contains("variable name expected")
    {
        "Codemode script errors"
    } else if lower.contains("oldtext")
        || lower.contains("old_text")
        || lower.contains("target content not found")
        || lower.contains("not found in the file")
        || lower.contains("matches multiple")
        || (lower.contains("match") && lower.contains("locations"))
    {
        "Ambiguous or nonmatching edits"
    } else if lower.contains("command not found")
        || lower.contains("not recognized as an internal")
        || lower.contains("no such program")
        || lower.contains("executable file not found")
        || lower.contains(": not found")
    {
        "Commands unavailable"
    } else if lower.contains("permission denied")
        || lower.contains("eacces")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("operation not permitted")
    {
        "Permission or auth errors"
    } else if lower.contains("syntax error")
        || lower.contains("compile")
        || lower.contains("error[e")
        || lower.contains("parse error")
        || lower.contains("typeerror")
    {
        "Syntax or build errors"
    } else if lower.contains("test result: failed")
        || lower.contains("assertion ")
        || lower.contains("panicked at")
        || lower.contains("pytest")
        || lower.contains("failed (")
    {
        "Test or assertion failures"
    } else if lower.contains("fatal:")
        || lower.contains("merge conflict")
        || lower.contains("not a git repository")
        || lower.contains("non-fast-forward")
        || lower.contains("cannot lock ref")
    {
        "Git or VCS errors"
    } else if lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("rate limit")
        || lower.contains("429")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("dns")
    {
        "Network or API errors"
    } else {
        "Other tool errors"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[hegel::test]
    fn abort_consumes_only_the_latest_prompt(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let delay = tc.draw(gs::integers::<i32>().min_value(-2).max_value(12));
        let prefix = "a".repeat(tc.draw(gs::integers::<u16>().max_value(16384)) as usize);
        let mut state = SessionSignals::default();
        let mut signals = FrustrationSignals::default();
        let start = DateTime::UNIX_EPOCH;
        state.prompt(&format!("{prefix} first"), start, &mut signals);
        state.prompt(&format!("{prefix} second"), start, &mut signals);
        assert_eq!(signals.repeated_prompts, 0);
        state.prompt(&format!(" {prefix}  SECOND "), start, &mut signals);
        assert_eq!(signals.repeated_prompts, 1);
        let end = start + chrono::Duration::seconds(i64::from(delay));
        state.abort(end, &mut signals);
        state.abort(start, &mut signals);
        assert_eq!(signals.rapid_aborts, u64::from((0..=10).contains(&delay)));
    }

    #[hegel::test]
    fn scoring_accepts_only_finite_parameters_and_results(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let draw = || f64::from_bits(tc.draw(gs::integers::<u64>()));
        let weights = std::array::from_fn(|_| draw());
        let bias = draw();
        let scorer = LinearScorer::from_weights(weights, bias);
        assert_eq!(
            scorer.is_ok(),
            weights.into_iter().chain([bias]).all(f64::is_finite)
        );
        if let Ok(scorer) = scorer {
            let signals = FrustrationSignals {
                correction_turns: tc.draw(gs::integers::<u64>()),
                ..Default::default()
            };
            let expected = bias + weights[0] * signals.correction_turns as f64;
            assert_eq!(
                scorer.score(&signals, None),
                expected.is_finite().then_some(expected)
            );
        }
    }
}
