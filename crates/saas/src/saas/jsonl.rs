//! Streaming JSONL session ingestion for built-in harnesses (Claude, Codex, pi,
//! OMP) and declarative custom harnesses.
use super::attribution::{Lineage, project_attr};
use super::coverage::Outcome;
use super::{
    CollectContext, CollectedImport, FileFingerprint, Requester, SessionMeta, SubagentMeta,
    TokenCounts, ToolResult, build_tool_observation_spans, build_usage_record_span, call_outcomes,
    clean_session_ref, coverage, fast_jsonl, file_fingerprint, fingerprint_matches, hex_id,
    live_usage,
    otlp_proto::{self, KeyValue, Span},
    parse_timestamp_ns, path_key, rollout, sanitize_tool_args, sanitize_tool_args_from_slice,
    side_counts, timestamp_value_ns, tool_failed, usage_span_id_bytes,
};
use engine::{
    agent::Agent, compressed, report::Source, result_size::result_characters, risk::SentKinds,
    scope::Scope,
};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fmt, fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::Mutex,
    time::UNIX_EPOCH,
};

struct ParsedToolCall {
    call_id: String,
    tool_name: String,
    args: Value,
    /// Names of the kinds of risky commands, `None` if nothing checked them.
    risk_kinds: Option<String>,
    at_ns: u64,
    subagent: SubagentMeta,
}

/// File-level metadata captured before streaming so an append during the scan
/// leaves the stored checkpoint stale on the next run.
struct SessionFileMeta {
    path_text: String,
    path_key: String,
    fingerprint: Option<FileFingerprint>,
    /// mtime is only a fallback for undated events: appending one call must
    /// not import the entire lifetime of a long-running session.
    fallback_ns: u64,
    fallback_session: String,
}

enum LineRead {
    Line,
    Eof,
    DamagedCompressed,
}

/// A session file admitted for parsing after the resume checkpoint check.
struct SessionFile<R> {
    reader: BufReader<R>,
    meta: SessionFileMeta,
    session_path: PathBuf,
    is_compressed: bool,
}

impl SessionFile<fs::File> {
    fn open_custom(
        path: &Path,
        ctx: &CollectContext<'_>,
        out_lock: &Mutex<&mut CollectedImport>,
    ) -> Result<Self, Outcome> {
        let Ok(fs_meta) = fs::metadata(path) else {
            return Err(Outcome::Failed);
        };
        if !fs_meta.is_file() {
            return Err(Outcome::Excluded);
        }
        let meta = admit_file_meta(
            path,
            path,
            &path.display().to_string(),
            &fs_meta,
            ctx,
            out_lock,
        )?;
        let Ok(file) = fs::File::open(path) else {
            return Err(Outcome::Failed);
        };
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, file),
            meta,
            session_path: path.to_path_buf(),
            is_compressed: false,
        })
    }
}

impl SessionFile<Box<dyn Read>> {
    fn open_agent(
        agent: Agent,
        path: &Path,
        ctx: &CollectContext<'_>,
        out_lock: &Mutex<&mut CollectedImport>,
    ) -> Result<Self, Outcome> {
        let Ok(fs_meta) = fs::metadata(path) else {
            return Err(Outcome::Failed);
        };
        // Compressing a session doesn't make it another one.
        let plain = compressed::plain_path(path);
        let session_path = plain.as_deref().unwrap_or(path);
        let first_location = coverage::first_location(agent, session_path);
        if !fs_meta.is_file()
            || first_location
                .as_deref()
                .is_some_and(compressed::session_exists)
        {
            return Err(Outcome::Excluded);
        }
        let path_text = first_location
            .as_deref()
            .unwrap_or(session_path)
            .display()
            .to_string();
        let meta = admit_file_meta(path, session_path, &path_text, &fs_meta, ctx, out_lock)?;
        let Ok(file) = compressed::open(path) else {
            return Err(Outcome::Failed);
        };
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, file),
            meta,
            session_path: session_path.to_path_buf(),
            is_compressed: plain.is_some(),
        })
    }
}

impl<R: Read> SessionFile<R> {
    fn next_line(&mut self, line_buf: &mut Vec<u8>) -> Result<LineRead, String> {
        match read_next_line(&mut self.reader, line_buf) {
            Ok(true) => Ok(LineRead::Line),
            Ok(false) => Ok(LineRead::Eof),
            // Nothing is sent yet, so a damaged compressed file only loses itself.
            Err(_) if self.is_compressed => Ok(LineRead::DamagedCompressed),
            Err(err) => Err(err),
        }
    }
}

fn admit_file_meta(
    path: &Path,
    session_path: &Path,
    path_text: &str,
    fs_meta: &fs::Metadata,
    ctx: &CollectContext<'_>,
    out_lock: &Mutex<&mut CollectedImport>,
) -> Result<SessionFileMeta, Outcome> {
    let key = path_key(path);
    let fingerprint = file_fingerprint(path, fs_meta, 0);
    if let Some(fp) = &fingerprint
        && let Some(existing) = ctx.resume_scope.and_then(|scope| scope.get(&key))
        && fingerprint_matches(existing, fp)
    {
        if let Ok(mut guard) = out_lock.lock() {
            guard.skip(existing);
        }
        return Err(Outcome::AlreadyImported);
    }
    Ok(SessionFileMeta {
        path_text: path_text.to_owned(),
        path_key: key,
        fingerprint,
        fallback_ns: fs_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0),
        fallback_session: session_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("session")
            .to_owned(),
    })
}

fn read_next_line(reader: &mut impl BufRead, line_buf: &mut Vec<u8>) -> Result<bool, String> {
    loop {
        line_buf.clear();
        let n = reader
            .read_until(b'\n', line_buf)
            .map_err(|_| "could not read a session record")?;
        if n == 0 {
            return Ok(false);
        }
        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
            line_buf.pop();
        }
        if !line_buf.is_empty() {
            return Ok(true);
        }
    }
}

/// Everything one JSONL session file contributes to an import.
struct ParsedSession {
    session_id: String,
    usage_units: Vec<Vec<Span>>,
    usage_count: usize,
    seen_tools: BTreeSet<String>,
    tool_calls: Vec<ParsedToolCall>,
    results: BTreeMap<String, ToolResult>,
    requests: Vec<coverage::Request>,
    contains_future: bool,
    /// Whether a response was left for the next import.
    is_unfinished: bool,
}

impl ParsedSession {
    fn new(session_id: String) -> Self {
        Self {
            session_id,
            usage_units: Vec::new(),
            usage_count: 0,
            seen_tools: BTreeSet::new(),
            tool_calls: Vec::new(),
            results: BTreeMap::new(),
            requests: Vec::new(),
            contains_future: false,
            is_unfinished: false,
        }
    }

    fn record_result(&mut self, call_id: &str, result: ToolResult) {
        self.results
            .entry(call_id.to_owned())
            .or_default()
            .add(result);
    }

    fn record_tool_call_with(
        &mut self,
        call_id: String,
        tool_name: &str,
        at_ns: u64,
        subagent: SubagentMeta,
        build_args: impl FnOnce() -> (Value, Option<String>),
    ) {
        if !self.seen_tools.insert(call_id.clone()) {
            return;
        }
        let (args, risk_kinds) = build_args();
        self.tool_calls.push(ParsedToolCall {
            call_id,
            tool_name: tool_name.to_owned(),
            args,
            risk_kinds,
            at_ns,
            subagent,
        });
    }

    fn apply_final_child_session_id(&mut self, raw_session_id: &str) {
        let child_session_id =
            (raw_session_id != self.session_id).then(|| raw_session_id.to_owned());
        for tc in &mut self.tool_calls {
            tc.subagent.child_session_id = child_session_id.clone();
        }
    }

    /// Emit tool observation pairs and hand the session to the uploader.
    fn finish(
        mut self,
        meta: SessionFileMeta,
        record_count: usize,
        lines_not_read: usize,
        ctx: &CollectContext<'_>,
        out_lock: &Mutex<&mut CollectedImport>,
    ) -> Result<Outcome, String> {
        let tool_count = self.tool_calls.len();
        let total_spans = self.usage_units.iter().map(Vec::len).sum::<usize>()
            + if ctx.collect_spans { tool_count * 2 } else { 0 };
        let mut encoded_units = None;
        if (self.usage_count > 0 || tool_count > 0) && ctx.collect_spans && total_spans > 0 {
            let mut all_units = Vec::with_capacity(self.usage_units.len() + tool_count);
            all_units.extend(self.usage_units);
            for tc in self.tool_calls {
                let result = self.results.get(&tc.call_id).copied().unwrap_or_default();
                let [root, tool] = build_tool_observation_spans(
                    ctx.agent_id,
                    ctx.client_name,
                    &self.session_id,
                    &tc.call_id,
                    &tc.tool_name,
                    &tc.args,
                    tc.risk_kinds,
                    result,
                    tc.at_ns,
                    &tc.subagent,
                );
                all_units.push(vec![root, tool]);
            }
            encoded_units = Some(all_units);
        }

        let mut guard = out_lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.usage_records_found += self.usage_count;
        guard.tool_calls_found += tool_count;
        guard.coverage.lines_not_read += lines_not_read;
        guard.requests.append(&mut self.requests);
        if self.usage_count + tool_count == 0 {
            return Ok(if record_count == 0 && lines_not_read > 0 {
                Outcome::Failed
            } else {
                Outcome::Excluded
            });
        }
        guard.sessions_found += 1;
        if let Some(all_units) = encoded_units {
            guard.add_session_iter(
                SessionMeta {
                    path_key: meta.path_key,
                    fingerprint: if self.contains_future || self.is_unfinished {
                        None
                    } else {
                        meta.fingerprint.map(|fp| FileFingerprint {
                            spans_accepted: total_spans,
                            ..fp
                        })
                    },
                },
                total_spans,
                all_units,
            )?;
        }
        Ok(Outcome::Imported)
    }
}

/// Names a record in its file. Usage records are known by it, so a line must keep its
/// number in every release.
#[derive(Clone, Copy)]
struct RecordNumber {
    line: usize,
    /// Set for a line that releases up to 0.8.16 couldn't read and didn't count.
    odd: Option<usize>,
}

impl fmt::Display for RecordNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.line)?;
        self.odd.map_or(Ok(()), |odd| write!(f, "+{odd}"))
    }
}

enum ScopeDecision {
    Include,
    SkipRecord,
    ExcludeFile,
}

enum LineDecision {
    Continue,
    ExcludeFile,
    Failed,
}

/// The usage in a `token_usage_record` line. Releases up to 0.8.16 read only the
/// `token_count` event of the same response, so that line names the response if there
/// is one. Until Codex can't write it any more, nothing says which ID is right.
struct HeldUsage {
    at_ns: u64,
    /// Empty if only the number of calls is asked for.
    unit: Vec<Span>,
}

/// Codex itself takes a session file for finished after this time without a change.
const HELD_NS_MAX: u64 = 7 * 24 * 60 * 60 * 1_000_000_000;

struct JsonlSessionCollector<'a> {
    ctx: &'a CollectContext<'a>,
    agent: Agent,
    source: Source,
    window: std::ops::RangeInclusive<u64>,
    path_text: String,
    fallback_ns: u64,
    is_advisor: bool,
    lineage_is_subagent: bool,
    parse_args: bool,
    file_is_subagent: bool,
    parent_session_id: Option<String>,
    forked_from: Option<String>,
    cwd_known: bool,
    project: Option<KeyValue>,
    raw_session_id: String,
    admitted: bool,
    codex: rollout::Rollout,
    /// The session that a Codex file names first. A fork copies the others.
    own_thread: Option<String>,
    has_copies: bool,
    held: Option<HeldUsage>,
    turn: Option<Turn>,
    /// Each message, with the place of its record in `usage_units` while only an odd
    /// line had it.
    assistant_ids: BTreeMap<String, Option<usize>>,
    turn_idx: usize,
    odd_lines: usize,
    lines_not_read: usize,
    noted: live_usage::Noted,
    call_outcomes: call_outcomes::CallOutcomes,
    side_counts: side_counts::SideCounts,
    session: ParsedSession,
}

impl<'a> JsonlSessionCollector<'a> {
    fn new(
        ctx: &'a CollectContext<'a>,
        agent: Agent,
        lineage: Lineage,
        meta: &SessionFileMeta,
        window: std::ops::RangeInclusive<u64>,
    ) -> Self {
        let source = match agent {
            Agent::Codex => Source::Codex,
            Agent::Claude => Source::Claude,
            Agent::Pi => Source::Pi,
            Agent::Omp => Source::Omp,
            Agent::Agy => Source::Agy,
        };
        let session_id = lineage
            .parent
            .clone()
            .unwrap_or_else(|| meta.fallback_session.clone());
        Self {
            ctx,
            agent,
            source,
            window,
            path_text: meta.path_text.clone(),
            fallback_ns: meta.fallback_ns,
            is_advisor: lineage.is_advisor,
            lineage_is_subagent: lineage.is_subagent,
            parse_args: ctx.collect_spans && !ctx.strip_args,
            file_is_subagent: lineage.is_subagent,
            parent_session_id: lineage.parent,
            forked_from: None,
            // Keep the first folder. Later records can name another one after a `cd`.
            cwd_known: lineage.cwd.is_some(),
            project: project_attr(ctx.project_names, ctx.home, lineage.cwd.as_deref()),
            raw_session_id: meta.fallback_session.clone(),
            admitted: matches!(ctx.scope, Scope::User),
            codex: rollout::Rollout::default(),
            own_thread: None,
            has_copies: false,
            held: None,
            turn: None,
            assistant_ids: BTreeMap::new(),
            turn_idx: 0,
            odd_lines: 0,
            lines_not_read: 0,
            noted: live_usage::Noted::default(),
            call_outcomes: call_outcomes::CallOutcomes::default(),
            side_counts: side_counts::SideCounts::default(),
            session: ParsedSession::new(session_id),
        }
    }

    fn check_scope_directory(&mut self, directory: Result<Option<&str>, ()>) -> ScopeDecision {
        if matches!(self.ctx.scope, Scope::User) {
            return ScopeDecision::Include;
        }
        let Ok(directory) = directory else {
            return ScopeDecision::ExcludeFile;
        };
        match self.ctx.scope.admits_directory(directory) {
            Ok(Some(true)) => {
                self.admitted = true;
                ScopeDecision::Include
            }
            Ok(Some(false)) | Err(_) => ScopeDecision::ExcludeFile,
            Ok(None) if !self.admitted => ScopeDecision::SkipRecord,
            Ok(None) => ScopeDecision::Include,
        }
    }

    fn check_fast_scope(&mut self, rec: &fast_jsonl::FastLine<'_>) -> ScopeDecision {
        if matches!(self.ctx.scope, Scope::User) {
            return ScopeDecision::Include;
        }
        let Ok(kind) = rec.kind.checked() else {
            return ScopeDecision::ExcludeFile;
        };
        let directory = match self.source {
            Source::Claude => rec.cwd.checked(),
            Source::Pi | Source::Omp if kind == Some("session") => rec.cwd.checked(),
            Source::Codex | Source::Pi | Source::Omp | Source::Agy => Ok(None),
        };
        self.check_scope_directory(directory)
    }

    fn check_codex_scope(&mut self, val: &Value) -> ScopeDecision {
        if matches!(self.ctx.scope, Scope::User) {
            return ScopeDecision::Include;
        }
        let kind = match val.get("type") {
            None | Some(Value::Null) => None,
            Some(Value::String(kind)) => Some(kind.as_str()),
            Some(_) => return ScopeDecision::ExcludeFile,
        };
        let directory = if matches!(kind, Some("session_meta" | "turn_context")) {
            match val.get("payload") {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Object(payload)) => match payload.get("cwd") {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(cwd)) => Ok(Some(cwd.as_str())),
                    Some(_) => Err(()),
                },
                Some(_) => Err(()),
            }
        } else {
            Ok(None)
        };
        self.check_scope_directory(directory)
    }

    fn latch_project(&mut self, cwd: Option<&str>) {
        if !self.cwd_known
            && let Some(cwd) = cwd
        {
            self.cwd_known = true;
            self.project = project_attr(self.ctx.project_names, self.ctx.home, Some(cwd));
        }
    }

    fn update_identity(
        &mut self,
        record_id: Option<&str>,
        rec_subagent: bool,
        rec_parent_call: Option<String>,
    ) -> SubagentMeta {
        if let Some(id) = record_id {
            self.raw_session_id = id.to_owned();
            if self.parent_session_id.is_none() {
                self.session.session_id = id.to_owned();
            }
        }
        if let Some(ref pid) = self.parent_session_id {
            self.session.session_id = pid.clone();
        }
        let child_session_id =
            (self.raw_session_id != self.session.session_id).then(|| self.raw_session_id.clone());
        SubagentMeta {
            is_subagent: self.file_is_subagent || rec_subagent,
            is_advisor: self.is_advisor,
            parent_session_id: self.parent_session_id.clone(),
            child_session_id,
            parent_tool_call_id: rec_parent_call,
        }
    }

    fn tool_subagent(
        &self,
        record_subagent: &SubagentMeta,
        block_parent_call: Option<String>,
    ) -> SubagentMeta {
        let parent_tool_call_id =
            block_parent_call.or_else(|| record_subagent.parent_tool_call_id.clone());
        SubagentMeta {
            is_subagent: record_subagent.is_subagent
                || (!self.is_advisor && parent_tool_call_id.is_some()),
            is_advisor: self.is_advisor,
            parent_session_id: record_subagent.parent_session_id.clone(),
            child_session_id: record_subagent.child_session_id.clone(),
            parent_tool_call_id,
        }
    }

    fn number_record(&mut self, is_odd: bool) -> RecordNumber {
        let line = self.turn_idx;
        if is_odd {
            self.odd_lines += 1;
        } else {
            self.turn_idx += 1;
        }
        RecordNumber {
            line,
            odd: is_odd.then_some(self.odd_lines),
        }
    }

    fn build_usage_span(
        &self,
        record_idx: impl fmt::Display,
        id_model: &str,
        model: &str,
        tokens: TokenCounts,
        at_ns: u64,
        subagent: &SubagentMeta,
    ) -> Span {
        let key = format!("import:{}#{record_idx}", self.path_text);
        let turn = self.turn.as_ref();
        let group = turn.map_or("unasked", |turn| &turn.group);
        let asked_by = turn.map_or(Some(Requester::Nobody), |turn| turn.by);
        let requested_by = match asked_by {
            // Its calls are marked as such.
            _ if self.is_advisor => None,
            Some(Requester::Person) if self.file_is_subagent => asked_by,
            _ if subagent.is_subagent => Some(Requester::Agent),
            _ => asked_by,
        };
        let turn_id = hex_id(&format!("{}\0{group}", self.raw_session_id), 16);
        build_usage_record_span(
            self.ctx.agent_id,
            self.ctx.client_name,
            &self.session.session_id,
            &key,
            &turn_id,
            requested_by,
            id_model,
            model,
            tokens,
            at_ns,
            subagent,
            self.project.clone(),
        )
    }

    /// One request keeps its ID in every copy of a session. Without an ID it
    /// can only match itself.
    fn note_omp_request(
        &mut self,
        record_idx: RecordNumber,
        record_id: Option<&str>,
        at_ns: u64,
        usage: &fast_jsonl::FastUsage,
        supporting: bool,
    ) {
        let tokens = usage.counts().total().unwrap_or(i64::MAX);
        if self.agent != Agent::Omp || tokens <= 0 {
            return;
        }
        let id = match record_id.filter(|id| !id.is_empty()) {
            Some(id) => id.to_owned(),
            None => format!("{}#{record_idx}", self.path_text),
        };
        self.session.requests.push(coverage::Request {
            id,
            at_ns,
            supporting,
            tokens,
            cost_usd: usage.cost,
        });
    }

    fn observe_fast_line(&mut self, line_buf: &[u8]) -> LineDecision {
        let first = serde_json::from_slice::<fast_jsonl::FastLine<'_>>(line_buf).ok();
        let mut is_odd = first.is_none();
        let replaced = is_odd
            .then(|| fast_jsonl::replace_half_characters(line_buf))
            .flatten();
        let rec = first.or_else(|| {
            let repaired = serde_json::from_slice(replaced.as_deref()?).ok();
            // The folder and ID in a repaired header would move the whole session.
            repaired.filter(|rec: &fast_jsonl::FastLine<'_>| !rec.is_session_header())
        });
        let Some(rec) = rec else {
            self.lines_not_read += 1;
            return LineDecision::Continue;
        };
        let content = rec
            .message
            .as_ref()
            .map_or(fast_jsonl::FastContent::Other, |msg| msg.parse_content());
        is_odd |= rec.message.as_ref().is_some_and(|msg| msg.is_odd(&content));
        let record_idx = self.number_record(is_odd);
        // An odd line adds its own call. What the other calls are named after, and
        // whether the file belongs to the project, is up to the other lines.
        let admitted = self.admitted;
        let scope = self.check_fast_scope(&rec);
        if is_odd {
            self.admitted = admitted;
        }
        match scope {
            ScopeDecision::Include if admitted || !is_odd => {}
            ScopeDecision::ExcludeFile if !is_odd => return LineDecision::ExcludeFile,
            _ => return LineDecision::Continue,
        }
        if !is_odd {
            self.latch_project(rec.cwd.as_deref());
        }
        let rec_parent = rec.parent_session().and_then(clean_session_ref);
        let rec_parent_call = rec.parent_tool_call_id().and_then(clean_session_ref);
        // Forks, rewinds and clones also name a parent session. Only a
        // task hands work to a subagent.
        let delegated = rec_parent.is_some()
            && rec
                .fork_trigger
                .as_deref()
                .map_or(self.lineage_is_subagent, |trigger| trigger == "task");
        let rec_subagent =
            !self.is_advisor && (rec.subagent_flags() || delegated || rec_parent_call.is_some());
        // Other flags cover one record. A person's session can hold a
        // subagent's records between those of the main agent.
        if rec.is_session_header() {
            self.file_is_subagent |= rec_subagent;
        }
        if rec_subagent && self.parent_session_id.is_none() {
            self.parent_session_id = rec_parent.clone().or_else(|| self.forked_from.clone());
        }
        if rec_parent.is_some() {
            self.forked_from = rec_parent;
        }
        let record_id = rec.record_session_id().filter(|_| !is_odd);
        let subagent = self.update_identity(record_id, rec_subagent, rec_parent_call);
        // Only a person starts a task. Messages that the app adds, or that
        // the main agent sends to a subagent, belong to the current one.
        // Nobody but omp writes to an advisor, so there each message counts.
        // Its calls are marked and start no task, but without a number from
        // the session, a copy of the file would give them others.
        if !rec.is_meta
            && (self.file_is_subagent || !rec_subagent)
            && let Some(msg) = rec.message.as_ref()
            && msg.role.as_deref() == Some("user")
            && (self.file_is_subagent || self.is_advisor || !msg.is_from_agent())
            && content.has_text()
        {
            // In the file of a subagent, only omp says that a person wrote it.
            let from_person = !self.file_is_subagent || msg.names_person();
            self.turn = Some(Turn::prompt(record_idx, from_person));
        }
        if self.agent == Agent::Omp && rec.is_sent_request() {
            self.turn = Some(Turn::prompt(record_idx, true));
        }
        let at_ns = rec.timestamp_ns(self.fallback_ns);
        let selected = self.window.contains(&at_ns);
        self.session.contains_future |= at_ns > *self.window.end();
        let mut extra_attrs = self.call_outcomes.observe(self.agent, &rec, at_ns);
        extra_attrs.extend(self.side_counts.observe(self.agent, &rec, at_ns));
        if !selected {
            return LineDecision::Continue;
        }
        if let Some(usage) = rec.supporting_usage() {
            self.note_omp_request(record_idx, rec.id.as_deref(), at_ns, &usage, true);
        }
        let Some(msg) = rec.message.as_ref() else {
            return LineDecision::Continue;
        };
        self.observe_fast_message(
            &rec,
            msg,
            content,
            record_idx,
            at_ns,
            &subagent,
            extra_attrs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_fast_message(
        &mut self,
        rec: &fast_jsonl::FastLine<'_>,
        msg: &fast_jsonl::FastMessage<'_>,
        content: fast_jsonl::FastContent<'_>,
        record_idx: RecordNumber,
        at_ns: u64,
        subagent: &SubagentMeta,
        extra_attrs: Vec<KeyValue>,
    ) -> LineDecision {
        if msg.role.as_deref() == Some("toolResult") {
            if let Some(cid) = msg.result_call_id() {
                let characters = msg.content_size();
                self.session
                    .record_result(cid, ToolResult::new(msg.failed(), characters));
            }
        } else if let fast_jsonl::FastContent::Blocks { blocks, .. } = content {
            self.observe_fast_blocks(&blocks, record_idx, at_ns, subagent);
        }
        let Some(usage) = &msg.usage else {
            return LineDecision::Continue;
        };
        let model = rec.model_of(msg);
        let tokens = usage.counts();
        if model.is_empty() || !tokens.total().is_some_and(|n| n > 0) {
            return LineDecision::Continue;
        }
        // Claude Code repeats the usage on each line of a message, and the first one
        // counts. A line that every release reads takes the place of an odd one, since
        // an earlier import may have sent it.
        let mut replaces = None;
        if self.agent == Agent::Claude
            && let Some(id) = msg.id.as_deref().filter(|id| !id.is_empty())
        {
            let odd_at = record_idx.odd.map(|_| self.session.usage_units.len());
            match self.assistant_ids.entry(id.to_owned()) {
                Entry::Vacant(entry) => {
                    entry.insert(odd_at);
                }
                Entry::Occupied(mut entry) => {
                    if record_idx.odd.is_none() {
                        replaces = entry.get_mut().take();
                    }
                    if replaces.is_none() {
                        return LineDecision::Continue;
                    }
                }
            }
        }
        if self.ctx.wanted.is_some_and(|wanted| !wanted.is(msg)) {
            return LineDecision::Continue;
        }
        if self.ctx.collect_spans {
            let mut span = self.build_usage_span(record_idx, model, model, tokens, at_ns, subagent);
            span.attributes.extend(extra_attrs);
            if live_usage::supports(self.agent)
                && let Some(entry) = rec.id.as_deref().filter(|id| !id.is_empty())
            {
                match self.noted.trace_id(self.ctx, &self.raw_session_id, entry) {
                    Ok(Some(trace_id)) => {
                        if let Some(bytes) = otlp_proto::hex_decode(trace_id) {
                            span.span_id = usage_span_id_bytes(trace_id);
                            span.trace_id = bytes;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => return LineDecision::Failed,
                }
                if let Some(wanted) = self.ctx.wanted {
                    wanted.found(&self.raw_session_id, entry, span);
                    return LineDecision::Continue;
                }
            }
            if let Some(unit) = replaces.and_then(|at| self.session.usage_units.get_mut(at)) {
                *unit = vec![span];
                return LineDecision::Continue;
            }
            self.session.usage_units.push(vec![span]);
        }
        if replaces.is_some() {
            return LineDecision::Continue;
        }
        self.note_omp_request(record_idx, rec.id.as_deref(), at_ns, usage, false);
        self.session.usage_count += 1;
        LineDecision::Continue
    }

    fn observe_fast_blocks(
        &mut self,
        blocks: &[(usize, fast_jsonl::FastBlock<'_>)],
        record_idx: RecordNumber,
        at_ns: u64,
        subagent: &SubagentMeta,
    ) {
        let client_name = self.ctx.client_name;
        let parse_args = self.parse_args;
        for (bidx, block) in blocks {
            let kind = block.kind.as_deref().unwrap_or("");
            if matches!(kind, "tool_use" | "toolCall")
                && let Some(name) = block.name.as_deref()
            {
                let cid = block
                    .id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("call-{record_idx}-{bidx}"));
                let block_parent_call = block.parent_tool_call_id().and_then(clean_session_ref);
                let tool_subagent = self.tool_subagent(subagent, block_parent_call);
                let raw_args = block.arguments.or(block.input);
                self.session
                    .record_tool_call_with(cid, name, at_ns, tool_subagent, || match raw_args {
                        Some(raw) if parse_args => {
                            let raw = raw.get().as_bytes();
                            (
                                sanitize_tool_args_from_slice(client_name, raw),
                                SentKinds::from_slice(name, raw).map(|kinds| kinds.to_string()),
                            )
                        }
                        _ => (json!({}), None),
                    });
            } else if kind == "tool_result"
                && let Some(cid) = block.tool_use_id.as_deref()
            {
                let characters = block.content.and_then(|raw| result_characters(raw.get()));
                self.session
                    .record_result(cid, ToolResult::new(block.failed(), characters));
            }
        }
    }

    fn observe_codex_line(&mut self, line_buf: &[u8]) -> LineDecision {
        let probe = serde_json::from_slice::<FastCodexProbe<'_>>(line_buf).ok();
        if let Some(probe) = &probe {
            let at_ns = probe
                .timestamp
                .as_ref()
                .and_then(fast_jsonl::FastTimestamp::to_ns)
                .unwrap_or(self.fallback_ns);
            let selected = self.window.contains(&at_ns);
            if probe.can_skip_dom() && (!self.admitted || probe.skip_without_dom(selected)) {
                self.session.contains_future |= self.admitted && at_ns > *self.window.end();
                // The number has to be the same as for a line that is read in full.
                self.turn_idx += usize::from(fast_jsonl::is_whole_value(line_buf));
                return LineDecision::Continue;
            }
        }
        // Codex writes no half characters, so such a line isn't repaired. Its model and
        // totals would change the records of the calls after it.
        let Ok(val) = serde_json::from_slice::<Value>(line_buf) else {
            self.lines_not_read += 1;
            return LineDecision::Continue;
        };
        let record_idx = self.turn_idx;
        self.turn_idx += 1;
        match self.check_codex_scope(&val) {
            ScopeDecision::Include => {}
            ScopeDecision::SkipRecord => return LineDecision::Continue,
            ScopeDecision::ExcludeFile => return LineDecision::ExcludeFile,
        }
        self.latch_project(val["payload"]["cwd"].as_str());
        let (rec_subagent, rec_parent, rec_parent_call) = detect_record_subagent(&val);
        if matches!(val["type"].as_str(), Some("session" | "session_meta"))
            || val["isSidechain"] == true
            || val["is_sidechain"] == true
        {
            self.file_is_subagent |= rec_subagent;
        }
        if let Some(pid) = rec_parent {
            self.file_is_subagent = true;
            self.parent_session_id = Some(pid);
        }
        let record_id = match val["type"].as_str() {
            Some("session") => val["id"].as_str(),
            Some("session_meta") => val["payload"]["id"].as_str(),
            _ => val["sessionId"].as_str(),
        }
        .filter(|id| !id.is_empty());
        debug_assert!(!self.is_advisor);
        let subagent = self.update_identity(record_id, rec_subagent, rec_parent_call);
        observe_turn(&val, record_idx, !self.file_is_subagent, &mut self.turn);
        let at_ns = parse_timestamp_ns(&val, val.get("message"), self.fallback_ns);
        let selected = self.window.contains(&at_ns);
        self.session.contains_future |= at_ns > *self.window.end();
        if val["type"] == "session_meta"
            && let Some(id) = val["payload"]["id"].as_str()
        {
            let own = self.own_thread.get_or_insert_with(|| id.to_owned());
            self.has_copies |= own != id || val["payload"]["forked_from_id"].is_string();
        }
        let was_open = self.codex.is_open();
        let native = self.codex.message(&val, selected, self.parse_args);
        let event_came = was_open
            && !self.codex.is_open()
            && val["payload"]["type"] == "token_count"
            && native
                .as_ref()
                .is_none_or(|message| message[rollout::RECORDED] == true);
        if event_came {
            // The event names the response, also if its time is for a later import.
            self.held = None;
        } else if !self.codex.is_open() || (native.is_some() && val["type"] == "token_usage_record")
        {
            self.send_held();
        }
        if !selected {
            return LineDecision::Continue;
        }
        if let Some(msg) = native.as_ref().or_else(|| val.get("message")) {
            self.observe_codex_message(&val, msg, native.is_some(), record_idx, at_ns, &subagent);
        }
        LineDecision::Continue
    }

    fn observe_codex_message(
        &mut self,
        val: &Value,
        msg: &Value,
        native: bool,
        record_idx: usize,
        at_ns: u64,
        subagent: &SubagentMeta,
    ) {
        if msg.get("role").and_then(Value::as_str) == Some("toolResult")
            && let Some(cid) = msg
                .get("toolCallId")
                .or_else(|| msg.get("tool_use_id"))
                .or_else(|| msg.get("tool_call_id"))
                .and_then(Value::as_str)
        {
            let result = ToolResult::new(tool_failed(msg), msg["resultCharacters"].as_u64());
            self.session.record_result(cid, result);
        }
        if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
            self.observe_codex_blocks(blocks, native, record_idx, at_ns, subagent);
        }
        let Some(usage) = msg.get("usage") else {
            return;
        };
        let model = msg
            .get("model")
            .or_else(|| val.get("model"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let tokens = parse_value_usage_tokens(usage);
        if model.is_empty() || !tokens.total().is_some_and(|n| n > 0) {
            return;
        }
        let turn_model = msg[rollout::TURN_MODEL]
            .as_str()
            .map(str::trim)
            .filter(|name| !name.is_empty());
        let mut unit = Vec::new();
        if self.ctx.collect_spans {
            unit.push(self.build_usage_span(
                record_idx,
                turn_model.unwrap_or(model),
                model,
                tokens,
                at_ns,
                subagent,
            ));
        }
        if val["type"] != "token_usage_record" {
            self.add_usage(unit);
        } else if !self.has_copies
            || val["payload"]["thread_id"].as_str() == self.own_thread.as_deref()
        {
            // A fork leaves a copied response to the session that asked for it.
            self.held = Some(HeldUsage { at_ns, unit });
        }
    }

    fn add_usage(&mut self, unit: Vec<Span>) {
        if !unit.is_empty() {
            self.session.usage_units.push(unit);
        }
        self.session.usage_count += 1;
    }

    /// Adds the last recorded response under the line of its record.
    fn send_held(&mut self) {
        if let Some(held) = self.held.take() {
            self.add_usage(held.unit);
        }
    }

    /// Decides at the end of the file about a response whose event can still come.
    fn finish_held(&mut self) {
        let Some(held) = &self.held else {
            return;
        };
        if self.window.end().saturating_sub(held.at_ns) >= HELD_NS_MAX {
            self.send_held();
        } else {
            // The next import has to read the file again, also without a change.
            self.held = None;
            self.session.is_unfinished = true;
        }
    }

    fn observe_codex_blocks(
        &mut self,
        blocks: &[Value],
        native: bool,
        record_idx: usize,
        at_ns: u64,
        subagent: &SubagentMeta,
    ) {
        let client_name = self.ctx.client_name;
        let parse_args = self.parse_args;
        for (bidx, block) in blocks.iter().enumerate() {
            let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "tool_use" | "toolCall")
                && let Some(name) = block.get("name").and_then(Value::as_str)
            {
                let cid = block
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("call-{record_idx}-{bidx}"));
                let block_parent_call = block
                    .get("parentToolCallId")
                    .or_else(|| block.get("parent_tool_call_id"))
                    .and_then(Value::as_str)
                    .and_then(clean_session_ref);
                let tool_subagent = self.tool_subagent(subagent, block_parent_call);
                self.session
                    .record_tool_call_with(cid, name, at_ns, tool_subagent, || {
                        if !parse_args {
                            return (json!({}), None);
                        }
                        let raw_args = block.get("arguments").or_else(|| block.get("input"));
                        let risks = if native {
                            block[rollout::RISK_KINDS].as_str().map(str::to_owned)
                        } else {
                            SentKinds::names(name, raw_args)
                        };
                        let args = raw_args.map_or_else(
                            || json!({}),
                            |args| sanitize_tool_args(client_name, args),
                        );
                        (args, risks)
                    });
            } else if kind == "tool_result"
                && let Some(cid) = block.get("tool_use_id").and_then(Value::as_str)
            {
                self.session
                    .record_result(cid, ToolResult::new(tool_failed(block), None));
            }
        }
    }
}

#[derive(Default, Deserialize)]
struct FastCodexProbe<'a> {
    #[serde(rename = "type", default, borrow)]
    kind: fast_jsonl::OptStr<'a>,
    #[serde(
        rename = "sessionId",
        default,
        borrow,
        deserialize_with = "fast_jsonl::de_opt_str"
    )]
    session_id: Option<Cow<'a, str>>,
    #[serde(
        rename = "isSidechain",
        default,
        deserialize_with = "fast_jsonl::de_lossy_bool"
    )]
    is_sidechain: bool,
    #[serde(
        rename = "is_sidechain",
        default,
        deserialize_with = "fast_jsonl::de_lossy_bool"
    )]
    is_sidechain_snake: bool,
    #[serde(default, borrow)]
    timestamp: Option<fast_jsonl::FastTimestamp<'a>>,
    #[serde(default, borrow)]
    payload: Option<&'a RawValue>,
    #[serde(default, borrow)]
    message: Option<&'a RawValue>,
}

#[derive(Default, Deserialize)]
struct CodexPayloadKind<'a> {
    #[serde(
        rename = "type",
        default,
        borrow,
        deserialize_with = "fast_jsonl::de_opt_str"
    )]
    kind: Option<Cow<'a, str>>,
}

impl FastCodexProbe<'_> {
    fn can_skip_dom(&self) -> bool {
        self.message.is_none()
            && self.session_id.as_deref().is_none_or(str::is_empty)
            && !self.is_sidechain
            && !self.is_sidechain_snake
            && matches!(self.kind.as_deref(), Some("response_item" | "event_msg"))
    }

    fn skip_without_dom(&self, selected: bool) -> bool {
        let payload_kind = self
            .payload
            .and_then(|raw| serde_json::from_str::<CodexPayloadKind<'_>>(raw.get()).ok())
            .and_then(|payload| payload.kind);
        match (self.kind.as_deref(), payload_kind.as_deref()) {
            (
                Some("event_msg"),
                Some(
                    "token_count" | "task_complete" | "turn_complete" | "turn_aborted"
                    | "task_started" | "turn_started" | "user_message",
                ),
            ) => false,
            (
                Some("response_item"),
                Some(
                    "function_call"
                    | "custom_tool_call"
                    | "local_shell_call"
                    | "function_call_output"
                    | "custom_tool_call_output",
                ),
            ) => !selected,
            (Some("response_item" | "event_msg"), _) => true,
            _ => false,
        }
    }
}

fn parse_value_usage_tokens(usage: &Value) -> TokenCounts {
    let non_negative = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| usage.get(*key))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0)
    };
    let (cache_write_5m, cache_write_1h) =
        if let Some(cc) = usage.get("cache_creation").and_then(Value::as_object) {
            let w5 = cc
                .get("ephemeral_5m_input_tokens")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0);
            let w1 = cc
                .get("ephemeral_1h_input_tokens")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0);
            (w5, w1)
        } else {
            (
                non_negative(&["cacheWrite", "cache_creation_input_tokens"]),
                0,
            )
        };
    TokenCounts {
        input: Some(non_negative(&["input", "input_tokens"])),
        output: Some(non_negative(&["output", "output_tokens"])),
        cache_read: Some(non_negative(&["cacheRead", "cache_read_input_tokens"])),
        cache_write_5m: Some(cache_write_5m),
        cache_write_1h: Some(cache_write_1h),
    }
}

pub(super) fn process_jsonl_file(
    root: &Path,
    path: &Path,
    ctx: &CollectContext<'_>,
    agent: Agent,
    window: std::ops::RangeInclusive<u64>,
    line_buf: &mut Vec<u8>,
    out_lock: &Mutex<&mut CollectedImport>,
) -> Result<Outcome, String> {
    let mut file = match SessionFile::open_agent(agent, path, ctx, out_lock) {
        Ok(file) => file,
        Err(outcome) => return Ok(outcome),
    };
    let lineage = Lineage::of(agent, root, &file.session_path);
    let mut collector = JsonlSessionCollector::new(ctx, agent, lineage, &file.meta, window);
    let use_fast = agent != Agent::Codex;

    loop {
        match file.next_line(line_buf)? {
            LineRead::Line => {}
            LineRead::Eof => break,
            LineRead::DamagedCompressed => return Ok(Outcome::Failed),
        }
        let decision = if use_fast {
            collector.observe_fast_line(line_buf)
        } else {
            collector.observe_codex_line(line_buf)
        };
        match decision {
            LineDecision::Continue => {}
            LineDecision::ExcludeFile => return Ok(Outcome::Excluded),
            LineDecision::Failed => return Ok(Outcome::Failed),
        }
    }

    if ctx.wanted.is_some() {
        return Ok(Outcome::Excluded);
    }
    collector.finish_held();
    if ctx.collect_spans {
        collector
            .session
            .apply_final_child_session_id(&collector.raw_session_id);
    }
    collector.session.finish(
        file.meta,
        collector.turn_idx,
        collector.lines_not_read,
        ctx,
        out_lock,
    )
}

/// Parse one custom harness JSONL session through its declarative `FieldMap`.
/// Each line is one record, folded into its parent session like the built-in
/// subagent transcripts, with arguments masked by the shared privacy boundary.
pub(super) fn process_custom_jsonl_file(
    path: &Path,
    ctx: &CollectContext<'_>,
    field_map: &engine::harness::FieldMap,
    window: std::ops::RangeInclusive<u64>,
    line_buf: &mut Vec<u8>,
    out_lock: &Mutex<&mut CollectedImport>,
) -> Result<Outcome, String> {
    let mut file = match SessionFile::open_custom(path, ctx, out_lock) {
        Ok(file) => file,
        Err(outcome) => return Ok(outcome),
    };
    let path_is_subagent = field_map.is_subagent_path(path);
    // `<parent>/<segment>/<child>.jsonl` names the parent session directory.
    let path_parent_session = path_is_subagent
        .then(|| path.parent()?.parent()?.file_name()?.to_str())
        .flatten()
        .and_then(clean_session_ref);
    let parse_args = ctx.collect_spans && !ctx.strip_args;
    let mut admitted = matches!(ctx.scope, Scope::User);
    let mut file_is_subagent = path_is_subagent;
    let mut parent_session_id = path_parent_session.clone();
    let mut parent_tool_call_id = None;
    let mut raw_session_id = file.meta.fallback_session.clone();
    let mut last_model: Option<String> = None;
    let mut cwd_known = false;
    let mut project = project_attr(ctx.project_names, ctx.home, None);
    let mut session = ParsedSession::new(
        path_parent_session.unwrap_or_else(|| file.meta.fallback_session.clone()),
    );
    let mut record_count = 0usize;
    let mut lines_not_read = 0usize;

    while matches!(file.next_line(line_buf)?, LineRead::Line) {
        let Ok(val) = serde_json::from_slice::<Value>(line_buf) else {
            lines_not_read += 1;
            continue;
        };
        let record_index = record_count;
        record_count += 1;
        let record = field_map.project(&val);
        if !matches!(ctx.scope, Scope::User) {
            match ctx.scope.admits_directory(record.cwd) {
                Ok(Some(true)) => admitted = true,
                Ok(Some(false)) | Err(_) => return Ok(Outcome::Excluded),
                Ok(None) if !admitted => continue,
                Ok(None) => {}
            }
        }
        if !cwd_known && let Some(cwd) = record.cwd {
            cwd_known = true;
            project = project_attr(ctx.project_names, ctx.home, Some(cwd));
        }
        if let Some(model) = record.model {
            last_model = Some(model.to_owned());
        }
        if let Some(call) = record.parent_tool_call_id.and_then(clean_session_ref) {
            file_is_subagent = true;
            parent_tool_call_id = Some(call);
        }
        if let Some(parent) = record.parent_session_id.and_then(clean_session_ref) {
            file_is_subagent = true;
            parent_session_id = Some(parent);
        }
        file_is_subagent |= record.is_subagent;
        if let Some(id) = record.session_id.and_then(clean_session_ref) {
            raw_session_id = id;
        }
        session.session_id = parent_session_id
            .clone()
            .unwrap_or_else(|| raw_session_id.clone());
        let subagent = SubagentMeta {
            is_subagent: file_is_subagent,
            is_advisor: false,
            parent_session_id: parent_session_id.clone(),
            child_session_id: (file_is_subagent && raw_session_id != session.session_id)
                .then(|| raw_session_id.clone()),
            parent_tool_call_id: parent_tool_call_id.clone(),
        };

        let at_ns = record.timestamp.map_or(file.meta.fallback_ns, |value| {
            timestamp_value_ns(value, file.meta.fallback_ns)
        });
        session.contains_future |= at_ns > *window.end();
        if !window.contains(&at_ns) {
            continue;
        }

        match (record.tool_name, record.tool_call_id, record.is_error) {
            (Some(tool_name), call_id, failed) => {
                let call_id = call_id
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("call-{record_index}"));
                if let Some(failed) = failed {
                    session.record_result(&call_id, ToolResult::new(failed, None));
                }
                let tool_input = record.tool_input;
                session.record_tool_call_with(call_id, tool_name, at_ns, subagent.clone(), || {
                    let risks = SentKinds::names(tool_name, tool_input.filter(|_| parse_args));
                    let args = sanitize_custom_tool_input(ctx.client_name, parse_args, tool_input);
                    (args, risks)
                });
            }
            // A result record names the call it completes.
            (None, Some(call_id), Some(failed)) => {
                session.record_result(call_id, ToolResult::new(failed, None));
            }
            (None, _, _) => {}
        }

        let tokens = (
            i64::try_from(record.tokens_in),
            i64::try_from(record.tokens_out),
        );
        let (Ok(input), Ok(output)) = tokens else {
            continue;
        };
        let Some(model) = last_model.as_deref() else {
            continue;
        };
        if input.checked_add(output).is_none_or(|total| total == 0) {
            continue;
        }
        if ctx.collect_spans {
            let key = format!("import:{}#{record_index}", file.meta.path_text);
            let turn_id = hex_id(&format!("{}\0{key}", session.session_id), 16);
            let span = build_usage_record_span(
                ctx.agent_id,
                ctx.client_name,
                &session.session_id,
                &key,
                &turn_id,
                None,
                model,
                model,
                TokenCounts {
                    input: Some(input),
                    output: Some(output),
                    cache_read: Some(0),
                    cache_write_5m: Some(0),
                    cache_write_1h: Some(0),
                },
                at_ns,
                &subagent,
                project.clone(),
            );
            session.usage_units.push(vec![span]);
        }
        session.usage_count += 1;
    }
    session.finish(file.meta, record_count, lines_not_read, ctx, out_lock)
}

fn sanitize_custom_tool_input(client_name: &str, parse_args: bool, input: Option<&Value>) -> Value {
    match input {
        Some(Value::String(encoded)) if parse_args => {
            // Some writers store arguments as encoded JSON.
            sanitize_tool_args_from_slice(client_name, encoded.as_bytes())
        }
        Some(other) if parse_args => sanitize_tool_args(client_name, other),
        _ => json!({}),
    }
}

fn detect_record_subagent(val: &Value) -> (bool, Option<String>, Option<String>) {
    let mut is_subagent = val["isSidechain"] == true
        || val["is_sidechain"] == true
        || val["isSubagent"] == true
        || val["is_subagent"] == true
        || val["subagent"] == true;
    let mut parent_session = None;
    let parent_call = [
        val.get("parentToolCallId"),
        val.get("parent_tool_call_id"),
        val["message"].get("parentToolCallId"),
        val["message"].get("parent_tool_call_id"),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .find_map(clean_session_ref);
    if parent_call.is_some() {
        is_subagent = true;
    }
    match val["type"].as_str() {
        Some("session_meta") => {
            let p = &val["payload"];
            if p["source"].as_str() == Some("subagent") || p["source"].get("subagent").is_some() {
                is_subagent = true;
            }
            let codex_parent = [
                p["source"]["subagent"]["thread_spawn"]["parent_thread_id"].as_str(),
                p["source"]["subagent"]["parent_thread_id"].as_str(),
                p["parent_thread_id"].as_str(),
            ]
            .into_iter()
            .flatten()
            .find_map(clean_session_ref);
            if let Some(pid) = codex_parent {
                is_subagent = true;
                parent_session = Some(pid);
            }
        }
        Some("session") => {
            let omp_parent = [
                val["parentSession"].as_str(),
                val["parent_session"].as_str(),
                val["parentSessionId"].as_str(),
                val["parent_session_id"].as_str(),
            ]
            .into_iter()
            .flatten()
            .find_map(clean_session_ref);
            if let Some(pid) = omp_parent {
                is_subagent = true;
                parent_session = Some(pid);
            }
        }
        _ => {}
    }
    (is_subagent, parent_session, parent_call)
}

/// A request, and all model calls that answer it.
struct Turn {
    group: String,
    by: Option<Requester>,
}

impl Turn {
    fn prompt(index: impl fmt::Display, from_person: bool) -> Self {
        Self {
            group: format!("prompt:{index}"),
            by: Some(if from_person {
                Requester::Person
            } else {
                Requester::Agent
            }),
        }
    }
}

// A prompt starts a task. A tool result may also have the user role, but it
// continues the current task. Never use the prompt text for identification.
fn observe_turn(record: &Value, index: usize, from_person: bool, turn: &mut Option<Turn>) {
    let payload = &record["payload"];
    let event = record["type"] == "event_msg";
    if event && (payload["type"] == "task_complete" || payload["type"] == "turn_aborted") {
        *turn = None;
        return;
    }
    if (record["type"] == "turn_context" || (event && payload["type"] == "task_started"))
        && let Some(id) = payload["turn_id"].as_str().filter(|s| !s.is_empty())
    {
        // Codex doesn't say who started it.
        *turn = Some(Turn {
            group: format!("codex:{id}"),
            by: None,
        });
        return;
    }
    let msg = &record["message"];
    let has_prompt = msg["role"] == "user"
        && (msg["content"].is_string()
            || msg["content"]
                .as_array()
                .is_some_and(|blocks| blocks.iter().any(|b| b["type"] == "text")));
    // Codex may repeat turn_context before each model request. Preserve
    // its explicit ID across the user_message that belongs to this turn.
    if has_prompt
        || (event
            && payload["type"] == "user_message"
            && !turn
                .as_ref()
                .is_some_and(|turn| turn.group.starts_with("codex:")))
    {
        *turn = Some(Turn::prompt(index, from_person));
    }
}
