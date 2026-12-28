//! What the two call controls decide, without files or a server.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const REPEAT_MAX: i64 = 3;
const FAIL_MIN_CALLS: i64 = 5;
const FAIL_RATE: f64 = 0.8;
const PAUSE_SECONDS: i64 = 30 * 60;
const OUTCOMES_KEPT: usize = 10;
const SESSIONS_MAX: usize = 64;
const TOOLS_MAX: usize = 256;
const SESSION_IDLE_NS: u64 = 24 * 60 * 60 * 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Off,
    Watch,
    Enforce,
}

impl Mode {
    /// A mode that this version doesn't know is off.
    fn parse(raw: &str) -> Self {
        match raw {
            "watch" => Self::Watch,
            "enforce" => Self::Enforce,
            _ => Self::Off,
        }
    }
}

/// The settings as the server sends them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub controls: Controls,
    pub task_alert: TaskAlert,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Controls {
    pub repeat: Repeat,
    pub failing: Failing,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Repeat {
    pub mode: String,
    pub max: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Failing {
    pub mode: String,
    pub min_calls: i64,
    pub rate: f64,
    pub pause_seconds: i64,
    /// When an administrator resumed a tool, by name.
    pub resumed: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskAlert {
    pub mode: String,
    pub threshold_usd: f64,
}

impl Config {
    pub fn watches_calls(&self) -> bool {
        self.controls.repeat.mode() != Mode::Off || self.controls.failing.mode() != Mode::Off
    }
}

impl Repeat {
    pub fn mode(&self) -> Mode {
        Mode::parse(&self.mode)
    }

    /// How many identical calls in a row are allowed.
    pub fn max(&self) -> i64 {
        if self.max < 1 { REPEAT_MAX } else { self.max }
    }
}

impl Failing {
    pub fn mode(&self) -> Mode {
        Mode::parse(&self.mode)
    }

    fn min_calls(&self) -> usize {
        let calls = if self.min_calls < 2 {
            FAIL_MIN_CALLS
        } else {
            self.min_calls
        };
        usize::try_from(calls).map_or(OUTCOMES_KEPT, |calls| calls.min(OUTCOMES_KEPT))
    }

    fn rate(&self) -> f64 {
        if self.rate > 0.0 && self.rate <= 1.0 {
            self.rate
        } else {
            FAIL_RATE
        }
    }

    fn pause_ns(&self) -> u64 {
        let seconds = if self.pause_seconds <= 0 {
            PAUSE_SECONDS
        } else {
            self.pause_seconds
        };
        seconds.unsigned_abs().saturating_mul(1_000_000_000)
    }

    fn resumed_ns(&self, tool: &str) -> Option<i64> {
        let at = self.resumed.as_ref()?.get(tool)?;
        chrono::DateTime::parse_from_rfc3339(at)
            .ok()?
            .timestamp_nanos_opt()
    }
}

impl TaskAlert {
    pub fn mode(&self) -> Mode {
        Mode::parse(&self.mode)
    }
}

/// What the controls remember between hook runs. It never has arguments.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub sessions: BTreeMap<String, Session>,
    pub tools: BTreeMap<String, Tool>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    /// The fingerprint of the last call.
    pub last: String,
    /// Identical calls in a row, with the last one.
    pub count: i64,
    pub touched: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Tool {
    /// The newest last, `true` for a failure.
    pub outcomes: Vec<bool>,
    pub paused_at: u64,
    pub paused_until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    Repeat,
    Failing,
}

impl Control {
    pub fn name(self) -> &'static str {
        match self {
            Self::Repeat => "repeat-cap",
            Self::Failing => "failing-tools",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Repeat => "Repeated identical calls",
            Self::Failing => "Tool that keeps failing",
        }
    }
}

#[derive(Debug, Default)]
pub struct Verdict {
    /// The first control in enforce mode that stops the call, and why.
    pub stop: Option<(Control, String)>,
    /// Controls in watch mode that would have stopped it.
    pub watched: Vec<(Control, String)>,
}

impl Verdict {
    fn consider(&mut self, mode: Mode, control: Control, reason: String) {
        match mode {
            Mode::Enforce => {
                self.stop.get_or_insert((control, reason));
            }
            Mode::Watch => self.watched.push((control, reason)),
            Mode::Off => {}
        }
    }
}

/// Identifies a call's tool and arguments without keeping them.
pub fn fingerprint(tool: &str, arguments: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(tool.as_bytes());
    hash.update([0]);
    hash.update(arguments);
    hash.finalize()
        .iter()
        .take(12)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Decides one call. `record` then notes it.
pub fn check(
    config: &Config,
    state: &State,
    session: &str,
    tool: &str,
    fingerprint: &str,
    now: u64,
) -> Verdict {
    let mut verdict = Verdict::default();
    if let Some(seen) = state.sessions.get(session)
        && !session.is_empty()
        && seen.last == fingerprint
        && seen.count >= config.controls.repeat.max()
    {
        let reason = format!(
            "Gentrail stopped this call: it is the same {tool} call with the same arguments {} times in a row. Try a different approach or ask the user.",
            seen.count.saturating_add(1)
        );
        verdict.consider(config.controls.repeat.mode(), Control::Repeat, reason);
    }
    if let Some(known) = state.tools.get(tool)
        && paused(config, tool, known, now)
    {
        let minutes = known.paused_until / 60_000_000_000;
        let reason = format!(
            "Gentrail paused {tool} because most of its recent calls failed. It resumes by itself at {:02}:{:02} UTC, or an admin can resume it on the Gentrail home page.",
            minutes / 60 % 24,
            minutes % 60
        );
        verdict.consider(config.controls.failing.mode(), Control::Failing, reason);
    }
    verdict
}

fn paused(config: &Config, tool: &str, known: &Tool, now: u64) -> bool {
    if known.paused_until == 0 || now >= known.paused_until {
        return false;
    }
    config
        .controls
        .failing
        .resumed_ns(tool)
        .is_none_or(|resumed| resumed < i64::try_from(known.paused_at).unwrap_or(i64::MAX))
}

/// Notes a proposed call. A stopped call counts too, so an agent that keeps
/// trying keeps being stopped.
pub fn record(state: &mut State, session: &str, fingerprint: &str, now: u64) {
    if session.is_empty() {
        return;
    }
    let seen = state.sessions.entry(session.to_owned()).or_default();
    if seen.last == fingerprint {
        seen.count = seen.count.saturating_add(1);
    } else {
        fingerprint.clone_into(&mut seen.last);
        seen.count = 1;
    }
    seen.touched = now;
    prune(state, now);
}

/// Notes whether a call failed, and pauses the tool when its recent calls
/// mostly failed. A success lifts the pause.
pub fn record_outcome(config: &Config, state: &mut State, tool: &str, failed: bool, now: u64) {
    let known = state.tools.entry(tool.to_owned()).or_default();
    known.outcomes.push(failed);
    let extra = known.outcomes.len().saturating_sub(OUTCOMES_KEPT);
    known.outcomes.drain(..extra);
    if !failed {
        (known.paused_at, known.paused_until) = (0, 0);
    } else if known.outcomes.len() >= config.controls.failing.min_calls()
        && !paused(config, tool, known, now)
    {
        let failures = known.outcomes.iter().filter(|failed| **failed).count();
        if failures as f64 / known.outcomes.len() as f64 >= config.controls.failing.rate() {
            known.paused_at = now;
            known.paused_until = now.saturating_add(config.controls.failing.pause_ns());
            // Judge afresh after the pause.
            known.outcomes.clear();
        }
    }
    prune(state, now);
}

/// Keeps the state small: idle sessions go first, then the oldest.
fn prune(state: &mut State, now: u64) {
    state
        .sessions
        .retain(|_, seen| now.saturating_sub(seen.touched) <= SESSION_IDLE_NS);
    if state.sessions.len() > SESSIONS_MAX {
        let mut oldest: Vec<_> = state
            .sessions
            .iter()
            .map(|(id, seen)| (seen.touched, id.clone()))
            .collect();
        oldest.sort();
        for (_, id) in oldest.iter().take(oldest.len() - SESSIONS_MAX) {
            state.sessions.remove(id);
        }
    }
    while state.tools.len() > TOOLS_MAX {
        state.tools.pop_last();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hegel::generators as gs;

    const START: u64 = 1_796_472_000 * 1_000_000_000;
    const SECOND: u64 = 1_000_000_000;

    fn enforce() -> Config {
        serde_json::from_value(serde_json::json!({"controls":{
            "repeat":{"mode":"enforce","max":3},
            "failing":{"mode":"enforce","min_calls":5,"rate":0.8,"pause_seconds":1800}}}))
        .unwrap()
    }

    fn call(config: &Config, state: &mut State, session: &str, tool: &str, args: &str) -> Verdict {
        let fingerprint = fingerprint(tool, args.as_bytes());
        let verdict = check(config, state, session, tool, &fingerprint, START);
        record(state, session, &fingerprint, START);
        verdict
    }

    fn peek(config: &Config, state: &State, tool: &str, now: u64) -> Verdict {
        check(config, state, "s", tool, "other", now)
    }

    // Exhaustive: The 4th identical call in a row is stopped, a different call
    // starts the count again, and sessions are counted apart.
    #[test]
    fn the_repeat_cap_stops_the_fourth_identical_call() {
        let (config, mut state) = (enforce(), State::default());
        let args = r#"{"command":"npm test"}"#;
        for _ in 0..3 {
            assert!(call(&config, &mut state, "s1", "Bash", args).stop.is_none());
        }
        let (control, reason) = call(&config, &mut state, "s1", "Bash", args).stop.unwrap();
        assert_eq!(control, Control::Repeat);
        assert_eq!(
            reason,
            "Gentrail stopped this call: it is the same Bash call with the same arguments 4 times in a row. Try a different approach or ask the user."
        );
        assert!(call(&config, &mut state, "s2", "Bash", args).stop.is_none());
        assert!(call(&config, &mut state, "s1", "Read", "{}").stop.is_none());
        assert!(call(&config, &mut state, "s1", "Bash", args).stop.is_none());
    }

    // Exhaustive: Watch mode never stops and reports what it would have done.
    #[test]
    fn watch_mode_only_reports() {
        let mut config = enforce();
        config.controls.repeat.mode = "watch".into();
        let mut state = State::default();
        for _ in 0..3 {
            call(&config, &mut state, "s", "Bash", "x");
        }
        let verdict = call(&config, &mut state, "s", "Bash", "x");
        assert!(verdict.stop.is_none());
        assert_eq!(verdict.watched.len(), 1);
        config.controls.repeat.mode = "off".into();
        let verdict = call(&config, &mut state, "s", "Bash", "x");
        assert!(verdict.stop.is_none() && verdict.watched.is_empty());
    }

    // Exhaustive: A tool is paused after enough failures, until the time ends,
    // an administrator resumes it or a call succeeds.
    #[test]
    fn a_failing_tool_is_paused_and_resumed() {
        let (mut config, mut state) = (enforce(), State::default());
        for i in 0..4 {
            record_outcome(&config, &mut state, "search", true, START + i * SECOND);
        }
        assert!(peek(&config, &state, "search", START).stop.is_none());
        record_outcome(&config, &mut state, "search", true, START + 5 * SECOND);
        let (control, reason) = peek(&config, &state, "search", START + 6 * SECOND)
            .stop
            .unwrap();
        assert_eq!(control, Control::Failing);
        assert!(reason.contains("paused search"), "{reason}");
        assert!(reason.contains("12:30 UTC"), "{reason}");
        assert!(
            peek(&config, &state, "Read", START + 6 * SECOND)
                .stop
                .is_none()
        );
        let later = START + 31 * 60 * SECOND;
        assert!(peek(&config, &state, "search", later).stop.is_none());

        config.controls.failing.resumed = Some(BTreeMap::from([(
            "search".to_owned(),
            "2026-12-05T12:00:10.5+00:00".to_owned(),
        )]));
        assert!(
            peek(&config, &state, "search", START + 11 * SECOND)
                .stop
                .is_none()
        );
        config.controls.failing.resumed = None;
        assert!(
            peek(&config, &state, "search", START + 11 * SECOND)
                .stop
                .is_some()
        );
        record_outcome(&config, &mut state, "search", false, START + 12 * SECOND);
        assert!(
            peek(&config, &state, "search", START + 13 * SECOND)
                .stop
                .is_none()
        );
    }

    // Exhaustive: Missing or impossible settings take the defaults, and an
    // unknown mode is off.
    #[test]
    fn settings_take_the_defaults() {
        let config: Config = serde_json::from_str(
            r#"{"controls":{"repeat":{"mode":"enforce"},"failing":{"mode":"block","min_calls":99,"rate":7}},"extra":1}"#,
        )
        .unwrap();
        assert_eq!(config.controls.repeat.max(), 3);
        assert_eq!(config.controls.failing.mode(), Mode::Off);
        assert_eq!(config.controls.failing.min_calls(), 10);
        assert_eq!(config.controls.failing.rate(), 0.8);
        assert_eq!(config.controls.failing.pause_ns(), 1800 * SECOND);
        assert_eq!(config.task_alert.mode(), Mode::Off);
    }

    // The repeat cap stops exactly the calls past the cap in a run of
    // identical calls, and a tool below the failure rate is never paused.
    #[hegel::test]
    fn the_controls_stop_only_past_their_limits(tc: hegel::TestCase) {
        let max = tc.draw(gs::integers::<i64>().min_value(1).max_value(5));
        let mut config = enforce();
        config.controls.repeat.max = max;
        let mut state = State::default();
        let (mut run, mut last) = (0, None);
        let calls = tc.draw(gs::vecs(gs::integers::<u8>().max_value(2)).max_size(30));
        for args in calls {
            run = if last == Some(args) { run + 1 } else { 1 };
            last = Some(args);
            let verdict = call(&config, &mut state, "s", "T", &args.to_string());
            assert_eq!(verdict.stop.is_some(), run > max);
        }
        let outcomes = tc.draw(gs::vecs(gs::booleans()).max_size(10));
        for failed in &outcomes {
            record_outcome(&config, &mut state, "U", *failed, START);
        }
        if peek(&config, &state, "U", START).stop.is_some() {
            // Some first part of the calls reached the rate.
            assert!((5..=outcomes.len()).any(|n| {
                let failures = outcomes[..n].iter().filter(|failed| **failed).count();
                failures as f64 / n as f64 >= 0.8
            }));
        }
    }

    // The state stays small however many sessions and tools there are.
    #[hegel::test]
    fn the_state_is_bounded(tc: hegel::TestCase) {
        let config = enforce();
        let mut state = State::default();
        let extra = tc.draw(gs::integers::<usize>().max_value(40));
        for i in 0..SESSIONS_MAX + extra {
            record(&mut state, &format!("s{i}"), "f", START + i as u64);
        }
        for i in 0..TOOLS_MAX + extra {
            record_outcome(&config, &mut state, &format!("t{i}"), true, START);
        }
        assert_eq!(state.sessions.len(), SESSIONS_MAX);
        assert_eq!(state.tools.len(), TOOLS_MAX);
        assert!(
            state
                .sessions
                .contains_key(&format!("s{}", SESSIONS_MAX + extra - 1))
        );
        record(&mut state, "new", "f", START + 3 * SESSION_IDLE_NS);
        assert_eq!(state.sessions.len(), 1);
    }
}
