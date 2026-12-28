//! Reports the usage of a model response soon after it finishes.
//!
//! A later history import reads the same response from the agent's session file,
//! and the server keeps one record per trace ID. So this doesn't trust the event
//! for anything but which response to look for. It reads that response back with
//! the importer's own reader, which gives it the importer's trace ID. Agents can
//! move or rewrite a session file, and that changes the ID an import would give.
//! Each trace ID is therefore written down before it is sent, for imports to use.
use super::{
    CollectContext, CollectTarget, CollectedImport, Connection, ProjectNames, SESSION_FOLDERS_MAX,
    fast_jsonl::{FastMessage, FastTimestamp},
    hex_id, otlp_proto, process_jsonl_file, send_live_spans,
};
use gentrail_core::{
    agent::Agent,
    harness::{HarnessRegistry, SessionFormat},
    scope::Scope,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

/// What the pi and omp extension sends after each model response.
pub const EVENT: &str = "MessageEnd";
/// Where the extension puts that event. The extension names it in its own code.
pub const EVENT_VARIABLE: &str = "GENTRAIL_HOOK_EVENT";

// The extension runs before the agent has written the response to its file.
const WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(200);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Each response reads its whole file. Leave a larger one to the next import.
const SESSION_BYTES_MAX: u64 = 256 * 1024 * 1024;

/// Agents whose extension reports responses and whose entries have stable IDs.
pub(super) fn supports(agent: Agent) -> bool {
    matches!(agent, Agent::Pi | Agent::Omp)
}

#[derive(Deserialize)]
struct Event<'a> {
    session_file: PathBuf,
    /// When the message says it was created, which the file repeats.
    #[serde(borrow)]
    timestamp: FastTimestamp<'a>,
}

/// The response that an event is about.
pub(super) struct Wanted {
    at_ns: u64,
    found: Mutex<Option<Found>>,
}

struct Found {
    session: String,
    entry: String,
    span: otlp_proto::Span,
}

impl Wanted {
    pub fn is(&self, message: &FastMessage<'_>) -> bool {
        message.role.as_deref() == Some("assistant")
            && message.timestamp.as_ref().and_then(FastTimestamp::to_ns) == Some(self.at_ns)
    }

    pub fn found(&self, session: &str, entry: &str, span: otlp_proto::Span) {
        *self.found.lock().unwrap_or_else(|e| e.into_inner()) = Some(Found {
            session: session.to_owned(),
            entry: entry.to_owned(),
            span,
        });
    }

    fn take(&self) -> Option<Found> {
        self.found.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Trace IDs that live reports noted for the responses of one session.
#[derive(Default)]
pub(super) struct Noted {
    session: Option<String>,
    trace_ids: BTreeMap<String, String>,
}

impl Noted {
    /// An unreadable list is an error. Without it, a response could be counted
    /// a second time.
    pub fn trace_id(
        &mut self,
        ctx: &CollectContext<'_>,
        session: &str,
        entry: &str,
    ) -> Result<Option<&str>, String> {
        if self.session.as_deref() != Some(session) {
            let path = noted_file(ctx.home, ctx.client_name, ctx.agent_id, session);
            let text = match fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
                Err(error) => return Err(format!("read live usage records: {error}")),
            };
            self.trace_ids.clear();
            for (entry, trace_id) in text
                .lines()
                .filter_map(|line| line.split_once(' '))
                .filter(|(_, id)| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                // The server kept the first one.
                self.trace_ids
                    .entry(entry.to_owned())
                    .or_insert_with(|| trace_id.to_owned());
            }
            self.session = Some(session.to_owned());
        }
        if self.trace_ids.is_empty() {
            return Ok(None);
        }
        Ok(self.trace_ids.get(&entry_key(entry)).map(String::as_str))
    }
}

fn entry_key(entry: &str) -> String {
    hex_id(entry, 16)
}

/// Hashed names, so that the list says nothing about the session.
fn noted_file(home: &Path, client: &str, agent_id: &str, session: &str) -> PathBuf {
    home.join(".gentrail")
        .join("live-usage")
        .join(hex_id(&format!("{client}\0{agent_id}\0{session}"), 16))
}

fn note(path: &Path, entry: &str, trace_id: &str) -> std::io::Result<()> {
    let mut folder = fs::DirBuilder::new();
    folder.recursive(true);
    let mut file = fs::OpenOptions::new();
    file.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        folder.mode(0o700);
        file.mode(0o600);
    }
    if let Some(parent) = path.parent() {
        folder.create(parent)?;
    }
    // One short write, so that lines of two responses can't mix.
    file.open(path)?
        .write_all(format!("{} {trace_id}\n", entry_key(entry)).as_bytes())
}

/// `None` leaves the response to the next history import. That is the only
/// effect of a failure, so the agent never hears about one.
pub fn report(home: &Path, agent: Agent, event: &[u8]) -> Option<()> {
    if !supports(agent) {
        return None;
    }
    let event: Event<'_> = serde_json::from_slice(event).ok()?;
    let wanted = Wanted {
        at_ns: event.timestamp.to_ns()?,
        found: Mutex::new(None),
    };
    let conn = Connection::load(home, agent).ok()??;
    let deadline = Instant::now() + WAIT;
    // The agent creates the file with the first response.
    let file = poll(deadline, || event.session_file.canonicalize().ok())?;
    let (root, path) = as_listed(home, agent, &file)?;
    // The server keeps the first copy of a record, so ask before sending one.
    let project_names = ProjectNames::fetch(&conn, 1, 500).ok()?;
    let ctx = CollectContext {
        home,
        project_names,
        target: CollectTarget::Builtin(agent),
        end: SystemTime::now(),
        scope: &Scope::User,
        agent_id: &conn.agent_id,
        client_name: &conn.client,
        cutoff: None,
        strip_args: true,
        collect_spans: true,
        resume_scope: None,
        wanted: Some(&wanted),
    };
    let mut read = None;
    let found = poll(deadline, || {
        let meta = fs::metadata(&path).ok()?;
        let state = (meta.len(), meta.modified().ok());
        if meta.len() > SESSION_BYTES_MAX || read == Some(state) {
            return None;
        }
        read = Some(state);
        let mut unused = CollectedImport::default();
        let (mut line, unused) = (Vec::new(), Mutex::new(&mut unused));
        let all = 0..=u64::MAX;
        process_jsonl_file(&root, &path, &ctx, agent, all, &mut line, &unused).ok()?;
        wanted.take()
    })?;
    let list = noted_file(home, &conn.client, &conn.agent_id, &found.session);
    note(
        &list,
        &found.entry,
        &otlp_proto::hex_encode(&found.span.trace_id),
    )
    .ok()?;
    send_live_spans(&conn, &[found.span], HTTP_TIMEOUT);
    Some(())
}

fn poll<T>(deadline: Instant, mut attempt: impl FnMut() -> Option<T>) -> Option<T> {
    loop {
        if let Some(value) = attempt() {
            return Some(value);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(POLL);
    }
}

/// The session root and file as an import names them. An import skips files in
/// other places, so nothing is reported for those either.
pub(super) fn as_listed(home: &Path, agent: Agent, file: &Path) -> Option<(PathBuf, PathBuf)> {
    if !file.to_str()?.ends_with(".jsonl") {
        return None;
    }
    session_roots(home, agent)?
        .into_iter()
        .find_map(|(root, resolved)| {
            let inside = file.strip_prefix(resolved).ok()?;
            let folders = inside.components().count().checked_sub(1)?;
            (folders <= usize::from(SESSION_FOLDERS_MAX)).then(|| (root.clone(), root.join(inside)))
        })
}

/// The session folders that an import reads, each with where it really is.
pub(super) fn session_roots(home: &Path, agent: Agent) -> Option<Vec<(PathBuf, PathBuf)>> {
    let registry = HarnessRegistry::load(home).ok()?;
    let canonical_home = home.canonicalize().ok()?;
    let roots = registry
        .all()
        .filter(|spec| spec.id == agent.name() && spec.sessions.format == SessionFormat::Jsonl)
        .flat_map(|spec| &spec.sessions.roots)
        .filter_map(|rel| {
            let root = home.join(rel);
            let resolved = root.canonicalize().ok()?;
            let inside = resolved.starts_with(&canonical_home) && resolved != canonical_home;
            inside.then_some((root, resolved))
        });
    Some(roots.collect())
}
