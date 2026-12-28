use super::*;
use serde::Deserialize;
use std::io::{BufRead, BufReader, Read};

// Pi emits a JSON event envelope around each text delta. Bound both layers.
const STREAM_MAX: u64 = 8 * 1024 * 1024;
const OUTPUT_MAX: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Confidence {
    Low,
    Medium,
    High,
}
impl Confidence {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    title: String,
    reason: String,
    #[serde(default)]
    details: String,
    proposed_change: String,
    confidence: Confidence,
    evidence_ids: Vec<String>,
}

// Agent prose is display-only. Changes, evidence and tracking always use local records.
pub(super) struct Suggestion {
    pub title: String,
    pub reason: String,
    pub details: String,
    pub proposed_change: String,
    pub confidence: Confidence,
    pub problem: String,
}

pub(super) struct Review {
    agent: fix::Agent,
    job: Option<Job>,
    pub suggestions: Vec<Suggestion>,
    pub in_place: bool,
}

struct Job {
    _process: fix::ReviewProcess,
    started: Instant,
    response: Receiver<Record>,
}

impl Job {
    fn start(handoff: &fix::Handoff) -> std::io::Result<Self> {
        let (sender, response) = mpsc::sync_channel(32);
        let (process, stdout) = fix::ReviewProcess::start(handoff)?;
        std::thread::Builder::new()
            .name("gentrail-review".into())
            .spawn(move || read_records(stdout, sender))?;
        Ok(Self {
            _process: process,
            started: Instant::now(),
            response,
        })
    }
}

fn read_records(stdout: impl Read, sender: mpsc::SyncSender<Record>) {
    let mut input = BufReader::new(stdout.take(STREAM_MAX));
    let mut line = String::new();
    let mut pending = String::new();
    let mut total = 0;
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Err(_) => return,
            Ok(_) => {}
        }
        // Print-mode harnesses write JSONL directly. Pi streams partial JSON strings.
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if value["type"] == "message_update"
            && value["assistantMessageEvent"]["type"] == "text_delta"
        {
            let Some(delta) = value["assistantMessageEvent"]["delta"].as_str() else {
                continue;
            };
            total += delta.len();
            if total > OUTPUT_MAX {
                return;
            }
            pending.push_str(delta);
            while let Some(end) = pending.find('\n') {
                if let Ok(record) = serde_json::from_str(&pending[..end])
                    && sender.send(record).is_err()
                {
                    return;
                }
                pending.drain(..=end);
            }
        } else if value.get("evidence_ids").is_some() {
            total += line.len();
            if total > OUTPUT_MAX {
                return;
            }
            if let Ok(record) = serde_json::from_str(&line)
                && sender.send(record).is_err()
            {
                return;
            }
        }
    }
    if let Ok(record) = serde_json::from_str(&pending) {
        let _ = sender.send(record);
    }
}

#[cfg(test)]
#[hegel::test]
fn pi_deltas_preserve_records_across_chunk_boundaries(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(1).max_value(400));
    let ids = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(8));
    let expected: Vec<_> = ids.iter().map(|id| format!("finding-{id}")).collect();
    let output = expected
        .iter()
        .map(|id| {
            serde_json::json!({
                "title":"Check dependencies","reason":"Tools missing","confidence":"high",
                "proposed_change":"Load environment","evidence_ids":[id]
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\nnot a record\n");
    let mut stream = String::new();
    for chunk in output.as_bytes().chunks(usize::from(width)) {
        let delta = String::from_utf8_lossy(chunk);
        stream.push_str(&serde_json::json!({"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":delta}}).to_string());
        stream.push('\n');
    }
    let (sender, receiver) = mpsc::sync_channel(32);
    read_records(stream.as_bytes(), sender);
    let actual: Vec<_> = receiver.into_iter().flat_map(|r| r.evidence_ids).collect();
    assert_eq!(actual, expected);
}

fn detail_prose(text: &str, limit: usize) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= limit
        && !text.chars().any(|c| {
            (c.is_control() && c != '\n')
                || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
}

fn prose(text: &str, limit: usize) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= limit
        && !text.chars().any(|c| {
            c.is_control()
                || c.is_numeric()
                || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
}

impl Review {
    pub(super) fn start(handoff: &fix::Handoff, in_place: bool) -> Self {
        Self {
            agent: handoff.agent(),
            job: Job::start(handoff).ok(),
            suggestions: Vec::new(),
            in_place,
        }
    }
    pub(super) fn running(&self) -> bool {
        self.job.is_some()
    }
    pub(super) fn status(&self) -> Option<String> {
        let Some(job) = self.job.as_ref() else {
            return self.suggestions.is_empty().then(|| {
                format!(
                    "No usable suggestions from {}. Showing local results.",
                    self.agent.label()
                )
            });
        };
        Some(format!(
            "{} {} is reviewing findings…",
            spinner(job.started.elapsed()),
            self.agent.label()
        ))
    }
    pub(super) fn poll(&mut self, analysis: &Analysis) {
        let Some(job) = &mut self.job else {
            return;
        };
        let mut done = job.started.elapsed() >= TIMEOUT;
        let mut records = Vec::new();
        for _ in 0..32 {
            match job.response.try_recv() {
                Ok(r) => records.push(r),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        for record in records {
            self.accept(record, analysis);
        }
        if done {
            self.job = None;
        }
    }
    fn accept(&mut self, record: Record, analysis: &Analysis) {
        if record.evidence_ids.is_empty()
            || record.evidence_ids.len() > analysis.recommendations.len()
            || !prose(&record.title, 58)
            || !prose(&record.reason, 90)
            || (!record.details.is_empty() && !detail_prose(&record.details, 600))
            || !prose(&record.proposed_change, 300)
        {
            return;
        }
        let mut members = std::collections::BTreeSet::new();
        let mut problem = None;
        for id in &record.evidence_ids {
            let Some(index) = id
                .strip_prefix("finding-")
                .and_then(|s| s.parse::<usize>().ok())
                .and_then(|n| n.checked_sub(1))
            else {
                return;
            };
            let Some(item) = analysis.recommendations.get(index) else {
                return;
            };
            if !analysis.actionable(item)
                || !members.insert(index)
                || *id != format!("finding-{}", index + 1)
                || problem.is_some_and(|p| p != item.suggestion())
            {
                return;
            }
            problem = Some(item.suggestion());
        }
        let Some(problem) = problem else {
            return;
        };
        if self
            .suggestions
            .iter()
            .any(|s| s.title.eq_ignore_ascii_case(&record.title) || s.problem == problem)
        {
            return;
        }
        self.suggestions.push(Suggestion {
            title: record.title,
            reason: record.reason,
            details: record.details,
            proposed_change: record.proposed_change,
            confidence: record.confidence,
            problem: problem.to_owned(),
        });
    }
}
