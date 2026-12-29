//! Gets the suggestions that a workspace asked this computer to review, and
//! sends back what happened to them.
//!
//! Call this only when a person opens that list, decides there or scans again
//! with it open. Never from a hook and never in the background. Only a kind, an
//! agent, states, times and counts travel. A title, a text or a command in an
//! answer is never read.
use super::{Connection, hex_id, http_with_timeout};
use chrono::{DateTime, NaiveDate, Utc};
use engine::{
    agent::Agent,
    analysis::SharedKind,
    report::Source,
    workspace_suggestions::{
        Entry, Event, Evidence, Listed, Report, Request, RequestState, Store, Theirs,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{path::Path, time::Duration};

const TIMEOUT: Duration = Duration::from_secs(5);
const LIST_BYTES_MAX: u64 = 1 << 20;
const SUGGESTIONS_MAX: usize = 64;
const ID_BYTES_MAX: usize = 128;
const PATH: &str = "/api/v1/agent-suggestions";

/// Why the workspace did not answer as expected. The local work stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The server is older than this feature.
    Unsupported,
    /// The key belongs to no person, or the server does not take it.
    SignIn,
    Deleted,
    Unreachable,
}

impl Problem {
    pub const fn text(self) -> &'static str {
        match self {
            Self::Unsupported => "Your workspace does not support this yet.",
            Self::SignIn => "Sign in with `gentrail saas login` to use this.",
            Self::Deleted => "This account or organization was deleted.",
            Self::Unreachable => "Cannot reach your workspace.",
        }
    }

    const fn of_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::SignIn,
            404 => Self::Unsupported,
            410 => Self::Deleted,
            _ => Self::Unreachable,
        }
    }
}

/// What the person can see now.
#[derive(Default)]
pub struct View {
    /// Without a sign-in there is no workspace to ask.
    pub signed_in: bool,
    pub entries: Vec<Entry>,
    pub problem: Option<Problem>,
}

impl View {
    /// Some change has not reached the workspace.
    pub fn unsent(&self) -> bool {
        self.entries.iter().any(|entry| !entry.sent)
    }
}

/// One key, with the agents that are connected with it.
struct Login {
    id: String,
    connection: Connection,
    agents: Vec<Agent>,
}

fn logins(home: &Path) -> Vec<Login> {
    let mut logins: Vec<Login> = Vec::new();
    for agent in Agent::ALL {
        let Ok(Some(connection)) = Connection::load(home, agent) else {
            continue;
        };
        let id = hex_id(
            &format!("{}\0{}", connection.endpoint, connection.api_key),
            8,
        );
        match logins.iter_mut().find(|login| login.id == id) {
            Some(login) => login.agents.push(agent),
            None => logins.push(Login {
                id,
                connection,
                agents: vec![agent],
            }),
        }
    }
    logins
}

pub fn signed_in(home: &Path) -> bool {
    !logins(home).is_empty()
}

fn base(connection: &Connection) -> &str {
    connection
        .endpoint
        .strip_suffix("/api/v1/decide")
        .unwrap_or(&connection.endpoint)
        .trim_end_matches('/')
}

#[derive(Deserialize)]
struct List {
    schema_version: u32,
    suggestions: Vec<Value>,
}

#[derive(Deserialize)]
struct Item {
    id: String,
    kind: String,
    agent: String,
    request: ItemRequest,
    #[serde(default)]
    evidence: Value,
    #[serde(default)]
    confidence: Value,
    #[serde(default)]
    impact: Value,
    #[serde(default)]
    reports: Vec<Value>,
}

#[derive(Deserialize)]
struct ItemRequest {
    state: String,
    at: DateTime<Utc>,
}

/// The counts of the workspace, with only dates and words that are known.
fn counted(value: Value) -> Option<Evidence> {
    let mut evidence: Evidence = serde_json::from_value(value).ok()?;
    let date = |text: Option<String>| {
        text.filter(|text| text.parse::<NaiveDate>().is_ok() && text.len() == 10)
    };
    evidence.from = date(evidence.from);
    evidence.to = date(evidence.to);
    evidence.covers = evidence
        .covers
        .filter(|covers| matches!(covers.as_str(), "all_agents" | "agent"));
    evidence.reason = evidence.reason.filter(|reason| {
        evidence.count.is_none()
            && matches!(
                reason.as_str(),
                "no_report" | "old_report" | "incomplete_data"
            )
    });
    Some(evidence)
}

/// An item and the sequence number of the report that the workspace keeps.
fn listed(value: Value) -> Option<(Listed, i64)> {
    let item: Item = serde_json::from_value(value).ok()?;
    if item.id.is_empty()
        || item.id.len() > ID_BYTES_MAX
        || !item
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    let agent = match item.agent.as_str() {
        "claude" => Some(Source::Claude),
        "codex" => Some(Source::Codex),
        "pi" => Some(Source::Pi),
        _ => None,
    };
    let kind = SharedKind::from_name(&item.kind);
    // A known suggestion has exactly the ID of the local one.
    if let (Some(agent), Some(kind)) = (agent, kind)
        && item.id != format!("{}-{}", agent.identity().0, kind.name())
    {
        return None;
    }
    let state = match item.request.state.as_str() {
        "sent" => RequestState::Sent,
        "dismissed" => RequestState::Dismissed,
        _ => return None,
    };
    let own = item.reports.into_iter().next();
    let seq = own
        .as_ref()
        .and_then(|report| report.get("seq"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    Some((
        Listed {
            id: item.id,
            agent,
            kind,
            request: Request {
                state,
                at: item.request.at,
            },
            theirs: counted(item.evidence).map(|evidence| Theirs {
                evidence,
                // Only known words and a real price.
                confidence: item
                    .confidence
                    .as_str()
                    .filter(|word| matches!(*word, "high" | "medium" | "low"))
                    .map(str::to_owned),
                usd_per_month: item.impact["usd_per_month"]
                    .as_f64()
                    .filter(|usd| *usd > 0.0 && *usd < 1e9),
            }),
            reported: own.and_then(|report| serde_json::from_value(report).ok()),
        },
        seq,
    ))
}

fn fetch(connection: &Connection) -> Result<Vec<(Listed, i64)>, Problem> {
    let mut response = http_with_timeout(TIMEOUT)
        .get(&format!("{}{PATH}?schema=1", base(connection)))
        .header("Authorization", &format!("Bearer {}", connection.api_key))
        .call()
        .map_err(|_| Problem::Unreachable)?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(Problem::of_status(status));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(LIST_BYTES_MAX)
        .read_to_vec()
        .map_err(|_| Problem::Unreachable)?;
    let list: List = serde_json::from_slice(&body).map_err(|_| Problem::Unreachable)?;
    if list.schema_version != 1 {
        return Err(Problem::Unreachable);
    }
    Ok(list
        .suggestions
        .into_iter()
        .take(SUGGESTIONS_MAX)
        .filter_map(listed)
        .collect())
}

#[derive(Serialize)]
struct Body<'a> {
    schema_version: u32,
    seq: i64,
    #[serde(flatten)]
    report: &'a Report,
}

fn put(connection: &Connection, id: &str, seq: i64, report: &Report) -> Result<(), Problem> {
    let body = serde_json::to_string(&Body {
        schema_version: 1,
        seq,
        report,
    })
    .map_err(|_| Problem::Unreachable)?;
    let response = http_with_timeout(TIMEOUT)
        .put(&format!("{}{PATH}/{id}/report", base(connection)))
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", connection.api_key))
        .send(body)
        .map_err(|_| Problem::Unreachable)?;
    match response.status().as_u16() {
        204 => Ok(()),
        status => Err(Problem::of_status(status)),
    }
}

/// Gets the lists, brings the local state up to date and sends what the
/// workspace does not have.
pub fn open(home: &Path) -> Result<View, String> {
    let logins = logins(home);
    if logins.is_empty() {
        return Ok(View::default());
    }
    let mut problem = None;
    let mut lists = Vec::new();
    for login in &logins {
        match fetch(&login.connection) {
            Ok(list) => lists.push((login, list)),
            Err(error) => problem = Some(error),
        }
    }
    // One ID has one login: the one of its agent, else the first that lists it.
    let mut chosen: Vec<(&Login, Listed, i64)> = Vec::new();
    for (login, list) in &lists {
        for (item, seq) in list {
            let own = item.agent.is_some_and(|source| {
                login
                    .agents
                    .iter()
                    .any(|agent| agent.name() == source.identity().0)
            });
            match chosen.iter().position(|(_, other, _)| other.id == item.id) {
                None => chosen.push((login, item.clone(), *seq)),
                Some(index) if own => chosen[index] = (login, item.clone(), *seq),
                Some(_) => {}
            }
        }
    }
    {
        let mut store = Store::open(home)?;
        for (login, item, seq) in &chosen {
            store.listed(&login.id, base(&login.connection), item, *seq)?;
        }
        for (login, _) in &lists {
            let ids: Vec<&str> = chosen
                .iter()
                .filter(|(other, _, _)| other.id == login.id)
                .map(|(_, item, _)| item.id.as_str())
                .collect();
            store.keep_only(&login.id, &ids)?;
        }
        for (_, item, _) in &chosen {
            store.refresh(home, &item.id, None)?;
        }
    }
    if !lists.is_empty() {
        problem = send(home, &logins)?.or(problem);
    }
    view(home, &logins, problem)
}

/// Records what happened here and sends it. It does not get the list again.
pub fn record(home: &Path, ids: &[String], event: Option<Event>) -> Result<View, String> {
    let logins = logins(home);
    if logins.is_empty() {
        return Ok(View::default());
    }
    {
        let mut store = Store::open(home)?;
        for id in ids {
            store.refresh(home, id, event)?;
        }
    }
    let problem = send(home, &logins)?;
    view(home, &logins, problem)
}

/// The local state, with no request.
pub fn cached(home: &Path) -> Result<View, String> {
    let logins = logins(home);
    if logins.is_empty() {
        return Ok(View::default());
    }
    view(home, &logins, None)
}

/// The local database is closed while a request waits.
fn send(home: &Path, logins: &[Login]) -> Result<Option<Problem>, String> {
    let entries = Store::open(home)?.entries()?;
    let mut problem = None;
    for entry in entries {
        let Some(login) = logins.iter().find(|login| login.id == entry.login) else {
            continue;
        };
        let Some(report) = entry.report.as_ref() else {
            continue;
        };
        if entry.sent || entry.request.state == RequestState::Gone {
            continue;
        }
        match put(&login.connection, &entry.id, entry.seq, report) {
            Ok(()) => Store::open(home)?.sent(&entry.login, &entry.id, entry.seq)?,
            Err(error) => problem = Some(error),
        }
    }
    Ok(problem)
}

fn view(home: &Path, logins: &[Login], problem: Option<Problem>) -> Result<View, String> {
    let store = Store::open(home)?;
    let mut entries: Vec<Entry> = Vec::new();
    for mut entry in store.entries()? {
        let current = logins.iter().any(|login| login.id == entry.login);
        if current && entry.listed() && !entries.iter().any(|other| other.id == entry.id) {
            entry.here = store.counted(&entry.id)?;
            // A row without a report has nothing to send.
            entry.sent |= entry.report.is_none();
            entries.push(entry);
        }
    }
    Ok(View {
        signed_in: true,
        entries,
        problem,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    // Exhaustive: Verify workspace suggestion parsing ignores unknown server fields and mismatched IDs.
    #[test]
    fn a_list_gives_a_kind_an_agent_and_numbers_only() {
        let (item, seq) = listed(json!({
            "schema_version": 1, "id": "claude-unchanged-retries", "kind": "unchanged-retries",
            "agent": "claude", "scope": "user", "params": {"command": "anything"},
            "title": "anything", "action": "anything",
            "request": {"state": "sent", "at": "2026-12-26T17:00:00Z"},
            "evidence": {"rule_version": 1, "from": "2026-11-26", "to": "<anything>", "count": 9,
                "sessions": null, "covers": "all_agents", "reason": "sessions_not_counted"},
            "impact": {"usd_per_month": null, "reason": "cannot_be_priced"},
            "confidence": "high", "reports": []
        }))
        .unwrap();
        assert_eq!(seq, 0);
        assert_eq!(item.kind, Some(SharedKind::UnchangedRetries));
        assert_eq!(item.agent, Some(Source::Claude));
        assert!(item.reported.is_none());
        let theirs = item.theirs.unwrap();
        assert_eq!((theirs.evidence.count, theirs.evidence.to), (Some(9), None));
        assert_eq!(theirs.confidence.as_deref(), Some("high"));
        assert_eq!(theirs.usd_per_month, None);
        // A word or a price that makes no sense is not known.
        for (confidence, usd, known) in [
            (json!("low"), json!(12.5), (Some("low"), Some(12.5))),
            (json!("<anything>"), json!(0), (None, None)),
            (json!(1), json!(-3), (None, None)),
            (json!(null), json!("12"), (None, None)),
        ] {
            let (item, _) = listed(json!({"id": "claude-unchanged-retries",
                "kind": "unchanged-retries", "agent": "claude",
                "request": {"state": "sent", "at": "2026-12-26T17:00:00Z"},
                "evidence": {"rule_version": 1}, "confidence": confidence,
                "impact": {"usd_per_month": usd}}))
            .unwrap();
            let theirs = item.theirs.unwrap();
            assert_eq!((theirs.confidence.as_deref(), theirs.usd_per_month), known);
        }
        // Only known words say why a number is missing.
        for (reason, text) in [
            ("no_report", "Not known: no report yet"),
            (
                "old_report",
                "Not known: the last report is too old to have it",
            ),
            (
                "incomplete_data",
                "Not known: no match found, but some records could not be checked",
            ),
            ("<anything>", "Not known"),
        ] {
            let evidence = json!({"rule_version": 1, "from": null, "to": null, "count": null,
                "sessions": null, "covers": "all_agents", "reason": reason});
            assert_eq!(counted(evidence).unwrap().text(), text);
        }
        // An ID that is not the local one is not this suggestion.
        assert!(
            listed(json!({"id": "codex-other", "kind": "unchanged-retries",
            "agent": "claude", "request": {"state": "sent", "at": "2026-12-26T17:00:00Z"}}))
            .is_none()
        );
    }

    // Exhaustive: Round-trip both applied and rolled-back workspace report contract payloads.
    #[test]
    fn reports_are_the_bodies_of_the_contract() {
        for example in [
            r#"{"schema_version":1,"seq":1798305001000,"evidence":{"rule_version":1,"from":"2026-11-26","to":"2026-12-26","count":6,"sessions":4,"covers":"agent","reason":null},"confidence":"high","approval":{"at":"2026-12-26T17:10:00Z"},"dismissal":null,"implementation":{"state":"applied","method":"agent_instruction","text":"standard","at":"2026-12-26T17:10:00Z","checked_at":"2026-12-26T17:10:01Z","reason":null},"rollback":null,"outcome":{"state":"collecting","since":"2026-12-26T17:10:00Z","before":null,"after":null,"reason":"under_30_days"}}"#,
            r#"{"schema_version":1,"seq":1798308001000,"evidence":{"rule_version":1,"from":null,"to":null,"count":null,"sessions":null,"covers":"agent","reason":"not_scanned"},"confidence":null,"approval":{"at":"2026-12-26T17:10:00Z"},"implementation":{"state":"rolled_back","method":"agent_instruction","text":"standard","at":"2026-12-26T18:00:00Z","checked_at":"2026-12-26T18:00:01Z"},"rollback":{"at":"2026-12-26T18:00:00Z"},"outcome":{"state":"unknown","reason":"under_30_days"}}"#,
        ] {
            let mut expected: Value = serde_json::from_str(example).unwrap();
            let report: Report = serde_json::from_value(expected.clone()).unwrap();
            let written = serde_json::to_value(Body {
                schema_version: 1,
                seq: expected["seq"].as_i64().unwrap(),
                report: &report,
            })
            .unwrap();
            // A field left out is the same as null.
            fill(&mut expected, &written);
            assert_eq!(written, expected);
        }
    }

    fn fill(expected: &mut Value, written: &Value) {
        if let (Value::Object(expected), Value::Object(written)) = (expected, written) {
            for (name, value) in written {
                let entry = expected.entry(name).or_insert(Value::Null);
                fill(entry, value);
            }
        }
    }
}
