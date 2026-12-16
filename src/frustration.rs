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
        let prefix: String = text
            .chars()
            .take(256)
            .collect::<String>()
            .to_ascii_lowercase();
        if [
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
        ]
        .iter()
        .any(|phrase| prefix.trim_start().starts_with(phrase))
        {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_streaks_agree_with_reference_for_all_eight_outcome_sequences() {
        for mask in 0_u32..256 {
            let mut state = SessionSignals::default();
            let mut signals = FrustrationSignals::default();
            let mut run = 0;
            let mut expected = 0;
            for index in 0..8 {
                let failed = mask & (1 << index) != 0;
                run = if failed { run + 1 } else { 0 };
                expected += u64::from(run == 3);
                state.outcome(failed, &mut signals);
                assert_eq!(signals.tool_failure_streaks, expected);
            }
        }
    }

    #[test]
    fn abort_clock_boundaries_and_full_prompt_identity() -> Result<(), Box<dyn std::error::Error>> {
        let start: DateTime<Utc> = "2026-01-10T00:00:00Z".parse()?;
        for (seconds, expected) in [(-1, 0), (0, 1), (10, 1), (11, 0)] {
            let mut state = SessionSignals::default();
            let mut signals = FrustrationSignals::default();
            state.prompt("Explain this code", start, &mut signals);
            let end = start + chrono::Duration::seconds(seconds);
            state.abort(end, &mut signals);
            state.abort(end, &mut signals);
            assert_eq!(signals.rapid_aborts, expected);
        }
        let mut state = SessionSignals::default();
        let mut signals = FrustrationSignals::default();
        let prefix = "a".repeat(8192);
        state.prompt(&format!("{prefix} first"), start, &mut signals);
        state.prompt(&format!("{prefix} second"), start, &mut signals);
        assert_eq!(signals.repeated_prompts, 0);
        state.prompt(&format!("  {prefix}   SECOND  "), start, &mut signals);
        assert_eq!(signals.repeated_prompts, 1);
        assert_eq!(signals.correction_turns, 0);
        Ok(())
    }

    #[test]
    fn optional_weights_are_explicit_finite_and_pluggable() -> Result<(), String> {
        let signals = FrustrationSignals {
            correction_turns: 2,
            repeated_prompts: 3,
            ..Default::default()
        };
        assert_eq!(LinearScorer::default().score(&signals, None), None);
        let scorer: &dyn FrustrationScorer =
            &LinearScorer::from_weights([2.0, 1.0, 0.0, 0.0], -1.0)?;
        assert_eq!(scorer.score(&signals, None), Some(6.0));
        assert!(LinearScorer::from_weights([f64::NAN; 4], 0.0).is_err());
        assert!(LinearScorer::from_weights([0.0; 4], f64::INFINITY).is_err());
        assert_eq!(
            LinearScorer::from_weights([f64::MAX; 4], 0.0)?.score(&signals, None),
            None
        );
        Ok(())
    }
}
