//! Best-effort local counters, independent of policy decisions and scan history.
use crate::{
    hook_files::Target,
    hooks::Agent,
    pii::{self, Finding, Kind},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path, time::SystemTime};

const FILE: &str = ".config/gentrail/protection-activity-v1.json";
const ERROR: &str = "Cannot read local protection counters";
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub last_seen: Option<DateTime<Utc>>,
    pub prompts: u64,
    pub inputs: u64,
    pub outputs: u64,
    pub blocked: u64,
    #[serde(default)]
    pub approval_requests: u64,
    pub errors: u64,
    pub warned: u64,
    pub redacted: u64,
    pub tokenization_matches: u64,
    pub findings: BTreeMap<Kind, u64>,
}
impl Counts {
    pub fn checks(&self) -> u64 {
        self.prompts
            .saturating_add(self.inputs)
            .saturating_add(self.outputs)
    }
    pub(crate) fn add(&mut self, other: &Self) {
        self.last_seen = self.last_seen.max(other.last_seen);
        for (target, value) in [
            (&mut self.prompts, other.prompts),
            (&mut self.inputs, other.inputs),
            (&mut self.outputs, other.outputs),
            (&mut self.blocked, other.blocked),
            (&mut self.approval_requests, other.approval_requests),
            (&mut self.errors, other.errors),
            (&mut self.warned, other.warned),
            (&mut self.redacted, other.redacted),
            (&mut self.tokenization_matches, other.tokenization_matches),
        ] {
            *target = target.saturating_add(value);
        }
        for (&kind, &value) in &other.findings {
            let n = self.findings.entry(kind).or_default();
            *n = n.saturating_add(value);
        }
    }
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Summary {
    pub agents: BTreeMap<Agent, Counts>,
    pub rule_blocks: u64,
}
type Days = BTreeMap<NaiveDate, Summary>;
fn recent(bytes: Option<&[u8]>, today: NaiveDate) -> Result<Days, String> {
    let mut days: Days = match bytes {
        Some(data) => serde_json::from_slice(data).map_err(|_| ERROR)?,
        None => Days::new(),
    };
    days.retain(|date, _| (0..7).contains(&(today - *date).num_days()));
    Ok(days)
}
pub(crate) fn read(home: &Path) -> Result<Summary, String> {
    let home = home.canonicalize().map_err(|_| ERROR)?;
    let mut summary = Summary::default();
    if let Some(target) = Target::open(&home.join(FILE), false, false)? {
        for day in recent(
            target.read()?.as_deref(),
            DateTime::<Utc>::from(SystemTime::now()).date_naive(),
        )?
        .into_values()
        {
            summary.rule_blocks = summary.rule_blocks.saturating_add(day.rule_blocks);
            for (agent, counts) in day.agents {
                summary.agents.entry(agent).or_default().add(&counts);
            }
        }
    }
    Ok(summary)
}
fn update(home: &Path, apply: impl FnOnce(&mut Summary, DateTime<Utc>)) -> Result<(), String> {
    let home = home.canonicalize().map_err(|_| ERROR)?;
    let target = Target::open(&home.join(FILE), true, true)?.ok_or(ERROR)?;
    let before = target.read()?;
    let now = DateTime::<Utc>::from(SystemTime::now());
    let mut days = recent(before.as_deref(), now.date_naive())?;
    apply(days.entry(now.date_naive()).or_default(), now);
    target.replace(
        &before,
        &Some(serde_json::to_vec(&days).map_err(|_| ERROR)?),
    )
}
pub(crate) fn rule_block(home: &Path) {
    let _ = update(home, |day, _| {
        day.rule_blocks = day.rule_blocks.saturating_add(1)
    });
}
#[derive(Clone, Copy)]
pub(crate) enum Event {
    Prompt,
    Input,
    Output,
}
#[derive(Clone, Copy)]
pub(crate) enum Action {
    Ask,
    Block,
    Warn,
    Redact,
    Tokenize,
}
pub(crate) fn record(
    home: &Path,
    agent: Agent,
    event: Event,
    action: Action,
    findings: Option<&[Finding]>,
) {
    let mut delta = Counts::default();
    match event {
        Event::Prompt => delta.prompts = 1,
        Event::Input => delta.inputs = 1,
        Event::Output => delta.outputs = 1,
    }
    if let Some(findings) = findings {
        for item in findings
            .iter()
            .filter(|item| item.kind != Kind::Placeholder)
        {
            *delta.findings.entry(item.kind).or_default() += 1;
        }
        if !delta.findings.is_empty() {
            match action {
                Action::Ask => delta.approval_requests = 1,
                Action::Block => delta.blocked = 1,
                Action::Warn => delta.warned = 1,
                Action::Redact => delta.redacted = 1,
                Action::Tokenize => delta.tokenization_matches = 1,
            }
        }
    } else {
        delta.errors = 1;
    }
    // A busy, full or damaged activity store must never change a hook response.
    let _ = update(home, |day, now| {
        delta.last_seen = Some(now);
        day.agents.entry(agent).or_default().add(&delta);
    });
}

#[cfg(test)]
#[test]
fn activity_window_includes_today_and_six_prior_utc_dates() -> Result<(), Box<dyn std::error::Error>>
{
    let today: NaiveDate = "2026-01-01".parse()?;
    let days: Days = (-8..=1)
        .map(|offset| (today + chrono::Duration::days(offset), Summary::default()))
        .collect();
    let current = recent(Some(&serde_json::to_vec(&days)?), today)?;
    assert_eq!(current.len(), 7);
    assert_eq!(current.keys().next().copied(), Some("2025-12-26".parse()?));
    assert_eq!(current.keys().last().copied(), Some(today));
    Ok(())
}

pub struct TextCheck {
    agent: Agent,
    action: Action,
    event: Event,
}
impl TextCheck {
    pub fn parse(agent: &str, mode: &str, event: &str) -> Result<Self, String> {
        let agent = Agent::parse(agent)?;
        if !matches!(agent, Agent::Pi | Agent::Omp) {
            return Err("invalid extension agent".into());
        }
        let action = match mode {
            "warn" => Action::Warn,
            "redact" => Action::Redact,
            "tokenize" => Action::Tokenize,
            _ => return Err("invalid protection mode".into()),
        };
        let event = match event {
            "prompt" => Event::Prompt,
            "output" => Event::Output,
            _ => return Err("invalid extension event".into()),
        };
        Ok(Self {
            agent,
            action,
            event,
        })
    }
    pub fn run(self, home: &Path, input: &mut impl std::io::Read) -> Result<String, String> {
        let result = (|| {
            let bytes = crate::hook::read_bounded(input)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "invalid text")?;
            let findings = pii::detect(text)?;
            let output = if matches!(self.action, Action::Redact) {
                pii::redact(text)?
            } else {
                serde_json::json!({"findings":findings,"detected":!findings.is_empty()}).to_string()
            };
            Ok((output, findings))
        })();
        record(
            home,
            self.agent,
            self.event,
            self.action,
            result.as_ref().ok().map(|(_, items)| items.as_slice()),
        );
        result.map(|(output, _)| output)
    }
}
