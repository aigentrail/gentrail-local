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

#[derive(Clone, Default, Serialize, serde::Deserialize)]
pub(crate) struct SessionSignals {
    previous_prompt: Option<[u8; 32]>,
    prompt_time: Option<DateTime<Utc>>,
    failures: u32,
    turn_tool_failures: u32,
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
        // Objective post-failure intervention: user replied within the same active session
        // after a previous turn with failed tool calls.
        let same_session = self.prompt_time.is_some_and(|prev| {
            let elapsed = timestamp.signed_duration_since(prev);
            elapsed >= chrono::Duration::zero() && elapsed <= chrono::Duration::hours(1)
        });
        if same_session && self.turn_tool_failures > 0 {
            signals.correction_turns += 1;
        }
        self.turn_tool_failures = 0;
        self.prompt_time = Some(timestamp);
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
        if failed {
            self.turn_tool_failures = self.turn_tool_failures.saturating_add(1);
        }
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

pub(crate) fn classify_failure(_output: &str) -> &'static str {
    // Semantic failure clustering is delegated to the local LLM harness.
    "Tool failure"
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
