//! Connected-agent SaaS parity: typed `Connection` persistence, `/api/v1/access`
//! verification, `/api/v1/decide` policy enforcement, and OTLP/HTTP JSON trace
//! export (`POST /v1/traces`) across all five harnesses (including OMP).

mod admission;
mod attribution;
mod call_outcomes;
mod connection;
mod conversations;
mod coverage;
mod decide;
mod fast_jsonl;
pub mod guard_controls;
mod jsonl;
pub mod live;
pub mod live_usage;
mod login;
mod multi;
mod otlp_export;
mod otlp_proto;
pub mod plan_limits;
mod policy_bundle;
mod progress;
mod receipts;
mod retry;
mod side_counts;
mod spans;
pub mod suggestions;
mod upload;

pub use connection::{
    CONNECTION_BYTES_MAX, Connection, DECIDE_RESPONSE_BYTES_MAX, INSTALLED_APPROVAL_WAIT_SECONDS,
    WhenUnreachable, bind_access, should_warn_unreachable_once, verify_access, verify_setup_access,
    warn_once,
};
pub use coverage::{HistoryCoverage, RequestTotals, SupportingRequests};
pub use decide::{DecideRequest, DecideResponse, Decision, decide};
pub use engine::codex_rollout::{self as rollout, Rollout, tool_failed};
pub use login::{desktop_login, desktop_login_with_timeout};
pub use multi::{
    ImportAgent, InterruptedImport, MultiHistoryImportReport, discover_local_session_counts,
    empty_import_hint, import_all_history_in_scope, import_all_history_with_options,
    sync_all_sessions_with_options, zero_session_hint,
};
pub use otlp_export::{build_otlp_payload, export_otlp_traces};
pub use otlp_proto::OtlpWireFormat;
pub use policy_bundle::{
    BundleSignature, PolicyAction, PolicyBundle, PolicyBundleRule, PolicyExecution, PolicyTier,
    fetch_policy_bundle, refresh_policy,
};
pub use progress::ImportProgress;

pub(crate) use pii::{
    cached_regex, sanitize_arg_string, sanitize_decision_args, sanitize_tool_args,
    sanitize_tool_args_from_slice,
};
pub(crate) use spans::SubagentMeta;

use attribution::ProjectNames;
use chrono::{DateTime, Utc};
use connection::{
    attr_int, attr_str, bulk_http_agent, fresh_id, hex_id, http_agent, http_with_timeout,
    policy_bundle_path, send_live_spans, validate_url, write_private_file,
};
use coverage::Outcome;
use decide::{decide_prepared, unreachable_response};
use engine::{SESSION_FOLDERS_MAX, agent::Agent, compressed, scope::Scope};
use jsonl::{process_custom_jsonl_file, process_jsonl_file};
use login::unix_now_secs;
use retry::{Sent, ThrottleState, backoff_delay, batch_encoder, send_batch_with_retry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spans::{
    Requester, TokenCounts, ToolResult, build_tool_observation_spans, build_usage_record_span,
    clean_session_ref, parse_timestamp_ns, timestamp_ns, timestamp_value_ns,
    tool_observation_trace_id, usage_span_id_bytes,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const IMPORT_STATE_BYTES_MAX: usize = 16 * 1024 * 1024;
const CHECKPOINT_FLUSH_EVERY_SESSIONS: usize = 10;

/// Options controlling bulk historical OTLP import and SaaS sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    pub dry_run: bool,
    pub window_days: Option<u32>,
    pub strip_args: bool,
    pub batch_spans: usize,
    pub batch_bytes: usize,
    pub concurrency: usize,
    pub resume: bool,
    pub reset_cursor: bool,
    pub max_retries: u32,
    pub retry_base_ms: u64,
    pub wire_format: OtlpWireFormat,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            window_days: Some(30),
            strip_args: false,
            batch_spans: 250,
            batch_bytes: 256 * 1024,
            concurrency: 6,
            resume: true,
            reset_cursor: false,
            max_retries: 4,
            retry_base_ms: 200,
            wire_format: OtlpWireFormat::default(),
        }
    }
}

/// Backfills individual historical tool-call observations and per-turn model
/// usage records for `agent` to SaaS (default last 30 days) and refreshes the
/// cached `PolicyBundle` (best-effort, ETag).
pub fn sync_sessions(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    agent: Agent,
) -> Result<usize, String> {
    let report =
        sync_sessions_with_options(home, end, scope, agent, &ImportOptions::default(), None)?;
    Ok(report.spans_accepted)
}

/// Configurable version of `sync_sessions` supporting bulk upload options and
/// live progress reporting.
pub fn sync_sessions_with_options(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
) -> Result<HistoryImportReport, String> {
    let conn = Connection::load(home, agent)?
        .ok_or_else(|| format!("no SaaS connection configured for {}", agent.name()))?;
    let report = import_history_in_scope(home, agent, options, on_progress, end.into(), scope)?;
    if !options.dry_run {
        refresh_policy(home, agent, &conn);
    }
    Ok(report)
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HistoryImportReport {
    pub agent: String,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_days: Option<u32>,
    pub sessions_found: usize,
    pub tool_calls_found: usize,
    pub usage_records_found: usize,
    pub spans_submitted: usize,
    pub spans_accepted: usize,
    pub spans_rejected: usize,
    /// Rejected spans that the server has from another person, or as another call.
    #[serde(skip_serializing_if = "is_zero")]
    pub spans_in_conflict: usize,
    /// Session files with such spans. The next import sends them again.
    #[serde(skip_serializing_if = "is_zero")]
    pub sessions_in_conflict: usize,
    /// Submitted spans for which the collector supplied no persistence receipt.
    pub spans_unverified: usize,
    /// Present as a pair only when every batch has an exact write breakdown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spans_created: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spans_replayed: Option<usize>,
    pub batches_sent: usize,
    pub strip_args: bool,
    /// `sent`, `hidden` by the organization, or `unsupported` by the server.
    /// Absent from a dry run, which doesn't contact the server, and when the
    /// setting couldn't be read but there was nothing to send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_names: Option<&'static str>,
    pub sessions_skipped_resumed: usize,
    /// Spans that earlier runs uploaded from the files skipped by this one.
    /// With `spans_submitted`, this covers every file with usage.
    pub spans_already_imported: usize,
    /// Session files that could not be read in full. Never checkpointed.
    #[serde(skip_serializing_if = "is_zero")]
    pub sessions_incomplete: usize,
    pub coverage: HistoryCoverage,
    /// Covers the files read by this run. Only omp records these requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supporting_requests: Option<SupportingRequests>,
    pub retries: usize,
    pub compressed_bytes_sent: usize,
    pub elapsed_ms: u64,
}

impl HistoryImportReport {
    /// Sessions imported by this run, then those left out of it.
    pub fn session_summary(&self) -> String {
        let mut summary = format!("{} session(s)", self.sessions_found);
        if self.sessions_skipped_resumed > 0 {
            summary.push_str(&format!(", {} resumed", self.sessions_skipped_resumed));
        }
        if self.sessions_incomplete > 0 {
            summary.push_str(&format!(", {} incomplete", self.sessions_incomplete));
        }
        summary
    }

    /// Says which records the server refused, and what happened to the others.
    pub fn conflict_summary(&self) -> Option<String> {
        (self.spans_in_conflict > 0).then(|| {
            format!(
                "The server refused {} span(s) from {} session file(s) ({}), because it has them from another account or as another call. All other spans were sent. The next import sends these files again.",
                self.spans_in_conflict, self.sessions_in_conflict, self.agent
            )
        })
    }

    /// Ingest acknowledgements describe storage, not dashboard freshness.
    pub fn span_summary(&self) -> String {
        let mut summary = format!(
            "{} submitted, {} accepted, {} rejected",
            self.spans_submitted, self.spans_accepted, self.spans_rejected
        );
        if let (Some(created), Some(replayed)) = (self.spans_created, self.spans_replayed) {
            summary.push_str(&format!(", {created} new, {replayed} already stored"));
        }
        if self.spans_unverified > 0 {
            summary.push_str(&format!(
                ", {} unverified (no server receipt)",
                self.spans_unverified
            ));
        }
        summary
    }
}

/// Compatibility entry point for callers that only have a policy decision.
/// A pre-tool decision must not count as a completed execution.
pub fn emit_tool_call_span(conn: &Connection, req: &DecideRequest, decision: &str, rule: &str) {
    live::report_check(
        conn,
        req,
        &req.invocation_id,
        decision,
        rule,
        "unavailable",
        None,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileFingerprint {
    mtime_secs: u64,
    mtime_nanos: u32,
    byte_len: u64,
    spans_accepted: usize,
    #[serde(default)]
    window_start: Option<Duration>,
    #[serde(default)]
    content_hash: String,
}

const COLLECTOR_HASH: &str = env!("GENTRAIL_COLLECTOR_HASH");

type HistoryImportState = BTreeMap<String, BTreeMap<String, FileFingerprint>>;

fn import_state_path(home: &Path) -> PathBuf {
    home.join(".gentrail").join("history-import-state.json")
}

/// Binds the checkpoint scope to the compile-time collector hash (rotates
/// automatically on any parser, redactor, or span-emitter change) and to the
/// credential/target identity. [`epoch_scope_key`] adds the server's monotonic
/// trace reset epoch. Neither a key nor the local project path is serialized in
/// the scope ID.
fn checkpoint_scope(
    collector: &str,
    identity: [&str; 7],
    org_id: Option<&str>,
    scope: &Scope,
) -> String {
    let mut hash = Sha256::new();
    for part in [collector].into_iter().chain(identity).chain(org_id) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    if let Scope::Dir(path) | Scope::Repo(path) = scope {
        hash.update(path.as_os_str().as_encoded_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn epoch_scope_key(scope_base: &str, epoch: u64) -> String {
    format!("v3:{scope_base}:e{epoch}")
}

/// Identifies a history file in checkpoints without storing its path.
fn path_key(path: &Path) -> String {
    hex_id(&path.display().to_string(), 32)
}

/// Fast bounded content fingerprint (first 4 KiB + last 4 KiB) so same-size
/// in-place edits within a single filesystem timestamp tick cannot silently skip.
fn hash_file_head_tail(path: &Path, byte_len: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: usize = 4096;
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(byte_len.to_be_bytes());
    let mut buf = [0u8; WINDOW];
    let head = file.read(&mut buf).ok()?;
    hasher.update(&buf[..head]);
    if byte_len > WINDOW as u64 {
        let tail_start = byte_len.saturating_sub(WINDOW as u64);
        if file.seek(SeekFrom::Start(tail_start)).is_ok() {
            let tail = file.read(&mut buf).ok()?;
            hasher.update(&buf[..tail]);
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for &b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

fn file_fingerprint(
    path: &Path,
    meta: &fs::Metadata,
    spans_accepted: usize,
) -> Option<FileFingerprint> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    let byte_len = meta.len();
    let content_hash = hash_file_head_tail(path, byte_len)?;
    Some(FileFingerprint {
        mtime_secs: dur.as_secs(),
        mtime_nanos: dur.subsec_nanos(),
        byte_len,
        spans_accepted,
        window_start: None,
        content_hash,
    })
}

fn fingerprint_matches(stored: &FileFingerprint, current: &FileFingerprint) -> bool {
    !stored.content_hash.is_empty()
        && stored.mtime_secs == current.mtime_secs
        && stored.mtime_nanos == current.mtime_nanos
        && stored.byte_len == current.byte_len
        && stored.content_hash == current.content_hash
}

/// Probe the ingest server with an empty OTLP envelope to learn the
/// organization's current monotonic trace reset epoch before consulting any
/// local skip checkpoint. Returns `Ok(None)` if the server does not attest an
/// epoch or the probe could not establish one (callers then fail closed by
/// disabling local cursor skipping).
fn probe_trace_epoch(conn: &Connection, format: OtlpWireFormat) -> Result<Option<u64>, String> {
    let http = bulk_http_agent();
    let auth = format!("Bearer {}", conn.api_key);
    let Ok(mut resp) = http
        .post(&conn.trace_url())
        .header("Content-Type", format.content_type())
        .header("Authorization", &auth)
        .send(format.empty_request())
    else {
        return Ok(None);
    };
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let _ = resp.body_mut().with_config().limit(16 * 1024).read_to_vec();
        return Ok(None);
    }
    receipts::read_epoch(&mut resp)
}

fn load_import_state(home: &Path) -> Result<HistoryImportState, String> {
    let path = import_state_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("stat history import state: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing to read non-regular history import state".into());
    }
    if meta.len() > IMPORT_STATE_BYTES_MAX as u64 {
        return Ok(BTreeMap::new());
    }
    let bytes = fs::read(&path).map_err(|e| format!("read history import state: {e}"))?;
    Ok(serde_json::from_slice(&bytes).unwrap_or_default())
}

fn save_import_state(home: &Path, state: &HistoryImportState) -> Result<(), String> {
    let dir = home.join(".gentrail");
    fs::create_dir_all(&dir).map_err(|e| format!("create .gentrail dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = import_state_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to write history import state through symlink".into());
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize history import state: {e}"))?;
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".history-import-state.{}.{seq}.tmp",
        std::process::id()
    ));
    let write_result = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create temp history import state: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod history import state: {e}"))?;
        }
        file.write_all(&bytes)
            .map_err(|e| format!("write history import state: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync history import state: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit history import state: {err}"));
    }
    Ok(())
}

/// Imports individual historical tool-call observations and per-turn model
/// usage records for `agent` as OTLP/HTTP JSON traces (zero raw transcript
/// text). `window_days = Some(30)` limits to the last 30 days; `None` performs
/// a full historical backfill across all retained sessions.
pub fn import_history(
    home: &Path,
    agent: Agent,
    dry_run: bool,
    window_days: Option<u32>,
) -> Result<HistoryImportReport, String> {
    let options = ImportOptions {
        dry_run,
        window_days,
        ..ImportOptions::default()
    };
    import_history_with_options(home, agent, &options, None)
}

/// Fast, gzipped, concurrent, throttled, resumable bulk history import.
pub fn import_history_with_options(
    home: &Path,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
) -> Result<HistoryImportReport, String> {
    import_history_in_scope(
        home,
        agent,
        options,
        on_progress,
        SystemTime::now(),
        &Scope::User,
    )
}

pub fn import_history_in_scope(
    home: &Path,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<HistoryImportReport, String> {
    import_target_in_scope(
        home,
        CollectTarget::Builtin(agent),
        agent,
        options,
        on_progress,
        end,
        scope,
    )
}

/// Imports a custom JSONL harness from `~/.config/gentrail/harnesses.json`
/// through its declarative `FieldMap`, with the same redaction, batching,
/// retries and resumable checkpoints as a built-in harness. Custom harnesses
/// have no saved account of their own, so spans upload with the saved
/// `connection` of a built-in agent and carry `source = <harness id>`.
pub fn import_custom_history_in_scope(
    home: &Path,
    harness_id: &str,
    connection: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<HistoryImportReport, String> {
    let registry = engine::harness::HarnessRegistry::load(home)?;
    let spec = registry
        .custom()
        .find(|spec| spec.id == harness_id)
        .ok_or_else(|| {
            format!("no custom harness '{harness_id}' in ~/.config/gentrail/harnesses.json")
        })?;
    if spec.sessions.format != engine::harness::SessionFormat::Jsonl {
        return Err(format!(
            "custom harness '{harness_id}' must use jsonl sessions to import history"
        ));
    }
    import_target_in_scope(
        home,
        CollectTarget::Custom(spec),
        connection,
        options,
        on_progress,
        end,
        scope,
    )
}

fn import_target_in_scope(
    home: &Path,
    target: CollectTarget<'_>,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<HistoryImportReport, String> {
    let started = Instant::now();
    let cutoff = options.window_days.map(|days| {
        end.checked_sub(Duration::from_secs(u64::from(days) * 86_400))
            .unwrap_or(UNIX_EPOCH)
    });

    let conn = if options.dry_run {
        Connection::load(home, agent).ok().flatten()
    } else {
        Some(
            Connection::load(home, agent)?
                .ok_or_else(|| format!("no SaaS connection configured for {}", agent.name()))?,
        )
    };
    let label = target.label();
    let agent_id = conn
        .as_ref()
        .map(|c| c.agent_id.clone())
        .unwrap_or_else(|| format!("gentrail-{label}"));
    let client_name = match target {
        CollectTarget::Builtin(_) => conn
            .as_ref()
            .map(|c| c.client.clone())
            .unwrap_or_else(|| label.to_owned()),
        CollectTarget::Custom(spec) => spec.id.clone(),
    };
    let target_identity = match target {
        CollectTarget::Builtin(_) => label.to_owned(),
        // A field map edit changes what each record means, so it must not
        // resume from checkpoints written under the old mapping.
        CollectTarget::Custom(spec) => format!(
            "custom\0{}\0{}\0{}",
            spec.id,
            agent.name(),
            serde_json::to_string(&spec.sessions).map_err(|e| format!("encode harness: {e}"))?
        ),
    };
    let scope_base = checkpoint_scope(
        COLLECTOR_HASH,
        [
            &target_identity,
            &agent_id,
            &client_name,
            scope.name(),
            &conn.as_ref().map(Connection::trace_url).unwrap_or_default(),
            conn.as_ref().map_or("", |c| c.api_key.as_str()),
            &format!("{:?}/{}", options.window_days, options.strip_args),
        ],
        conn.as_ref().and_then(|c| c.org_id.as_deref()),
        scope,
    );
    let trace_epoch = if !options.dry_run
        && let Some(c) = conn.as_ref()
    {
        probe_trace_epoch(c, options.wire_format)?
    } else {
        None
    };
    let project_names = match conn.as_ref().filter(|_| !options.dry_run) {
        Some(c) => ProjectNames::fetch(c, options.max_retries, options.retry_base_ms),
        None => Ok(ProjectNames::Unsupported),
    };
    let window_start = cutoff.map(|t| t.duration_since(UNIX_EPOCH).unwrap_or_default());
    let mut state = if options.resume || options.reset_cursor {
        load_import_state(home)?
    } else {
        BTreeMap::new()
    };
    let mut dirty = false;
    if options.reset_cursor {
        let prefix = format!("v3:{scope_base}:");
        let before = state.len();
        state.retain(|k, _| !k.starts_with(&prefix));
        dirty = state.len() != before;
    }
    // Fail closed: only skip locally when the server explicitly attested its
    // current trace reset epoch. Otherwise re-send and let the server dedupe.
    let resume_scope = if !options.dry_run
        && options.resume
        && !options.reset_cursor
        && let Some(epoch) = trace_epoch
    {
        let key = epoch_scope_key(&scope_base, epoch);
        state.get(&key).cloned().map(|mut files| {
            // A backdated --end may expose earlier events in an unchanged file.
            files.retain(|_, fp| fp.window_start <= window_start);
            files
        })
    } else {
        None
    };
    let ctx = CollectContext {
        home,
        // Without the setting, the writer refuses the first session.
        project_names: project_names.clone().unwrap_or(ProjectNames::Unsupported),
        target,
        end,
        scope,
        agent_id: &agent_id,
        client_name: &client_name,
        cutoff,
        strip_args: options.strip_args,
        collect_spans: !options.dry_run,
        resume_scope: resume_scope.as_ref(),
        wanted: None,
    };
    let (mut report, collected) = if options.dry_run {
        (HistoryImportReport::default(), collect(home, &ctx, None)?)
    } else {
        let conn = conn.as_ref().ok_or("missing SaaS connection")?;
        upload::Upload {
            home,
            conn,
            options,
            on_progress,
            scope_base: &scope_base,
            initial_epoch: trace_epoch,
            window_start,
            started,
            refusal: project_names.as_ref().err().cloned(),
        }
        .run(&ctx, state, dirty)?
    };
    report.agent = label.to_owned();
    report.dry_run = options.dry_run;
    report.window_days = options.window_days;
    report.sessions_found = collected.sessions_found;
    report.tool_calls_found = collected.tool_calls_found;
    report.usage_records_found = collected.usage_records_found;
    report.sessions_skipped_resumed = collected.sessions_skipped_resumed;
    report.spans_already_imported = collected.spans_already_imported;
    report.sessions_incomplete = collected.sessions_incomplete;
    report.coverage = collected.coverage;
    report.supporting_requests = matches!(target, CollectTarget::Builtin(Agent::Omp))
        .then(|| SupportingRequests::reconcile(&collected.requests));
    report.strip_args = options.strip_args;
    report.project_names = project_names
        .ok()
        .filter(|_| !options.dry_run)
        .map(ProjectNames::as_str);
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    if !options.dry_run
        && matches!(target, CollectTarget::Builtin(Agent::Codex))
        && let Some(conn) = &conn
    {
        plan_limits::after_import(home, conn, scope, cutoff.unwrap_or(UNIX_EPOCH));
    }
    Ok(report)
}

fn collect(
    home: &Path,
    ctx: &CollectContext<'_>,
    writer: Option<upload::Writer>,
) -> Result<CollectedImport, String> {
    let registry = engine::harness::HarnessRegistry::load(home)?;
    let mut collected = CollectedImport {
        writer,
        ..CollectedImport::default()
    };
    let specs: Vec<&engine::harness::HarnessSpec> = match ctx.target {
        CollectTarget::Builtin(agent) => registry
            .all()
            .filter(|spec| spec.id == agent.name())
            .collect(),
        CollectTarget::Custom(spec) => vec![spec],
    };
    let mut roots = Vec::new();
    for spec in specs {
        // Some installations link their session root to another directory
        // under HOME. Never follow that link outside the selected home.
        let canonical_home = home
            .canonicalize()
            .map_err(|_| "cannot resolve import home")?;
        for rel in &spec.sessions.roots {
            let root = home.join(rel);
            let Ok(resolved) = root.canonicalize() else {
                continue;
            };
            if !resolved.starts_with(&canonical_home) || resolved == canonical_home {
                collected.coverage.folders_not_read += 1;
                continue;
            }
            roots.push((root, &spec.sessions.format));
        }
    }
    if let Some(writer) = &collected.writer {
        // Uploads hold back the reader, so only a listing made in advance can
        // tell how much is left.
        let (mut paths, mut files) = (Vec::new(), HistoryCoverage::default());
        for (root, format) in &roots {
            match format {
                engine::harness::SessionFormat::Jsonl => {
                    collect_jsonl_paths(root, ctx.target, 0, &mut paths, &mut files);
                }
                engine::harness::SessionFormat::Sqlite => {
                    paths.extend(conversations::list(root, &mut files));
                }
            }
        }
        writer.expect_files(
            files.found + paths.len(),
            paths
                .iter()
                .map(|path| (path_key(path), ctx.bytes_to_send(path))),
        );
    }
    for (root, format) in &roots {
        match format {
            engine::harness::SessionFormat::Jsonl => {
                collect_session_records(root, ctx, &mut collected, 0)?;
            }
            engine::harness::SessionFormat::Sqlite => {
                conversations::collect(root, ctx, &mut collected)?;
            }
        }
    }
    if let Some(writer) = collected.writer.take() {
        writer.finish(collected.coverage)?;
    }
    Ok(collected)
}

struct SessionMeta {
    path_key: String,
    fingerprint: Option<FileFingerprint>,
}

#[derive(Default)]
struct CollectedImport {
    sessions_found: usize,
    sessions_skipped_resumed: usize,
    spans_already_imported: usize,
    sessions_incomplete: usize,
    tool_calls_found: usize,
    usage_records_found: usize,
    coverage: HistoryCoverage,
    requests: Vec<coverage::Request>,
    writer: Option<upload::Writer>,
}

impl CollectedImport {
    /// Records what happened to one listed file.
    fn count(&mut self, outcome: Outcome, path_key: &str) {
        self.coverage.add(outcome);
        if let Some(writer) = &self.writer {
            writer.file_done(self.coverage, path_key);
        }
    }

    /// An earlier run uploaded this file, and the server confirmed it.
    fn skip(&mut self, checkpoint: &FileFingerprint) {
        self.sessions_skipped_resumed += 1;
        self.spans_already_imported += checkpoint.spans_accepted;
    }

    fn add_session_iter<I>(
        &mut self,
        meta: SessionMeta,
        total_spans: usize,
        units: I,
    ) -> Result<(), String>
    where
        I: IntoIterator<Item = Vec<otlp_proto::Span>>,
    {
        self.writer
            .as_mut()
            .ok_or("missing history writer")?
            .add_session_iter(meta, total_spans, units)
    }
}

/// Harness whose session files a collection reads.
#[derive(Clone, Copy)]
enum CollectTarget<'a> {
    Builtin(Agent),
    Custom(&'a engine::harness::HarnessSpec),
}

impl<'a> CollectTarget<'a> {
    fn label(self) -> &'a str {
        match self {
            Self::Builtin(agent) => agent.name(),
            Self::Custom(spec) => &spec.id,
        }
    }
}

struct CollectContext<'a> {
    home: &'a Path,
    project_names: ProjectNames,
    target: CollectTarget<'a>,
    end: SystemTime,
    scope: &'a Scope,
    agent_id: &'a str,
    client_name: &'a str,
    cutoff: Option<SystemTime>,
    strip_args: bool,
    collect_spans: bool,
    resume_scope: Option<&'a BTreeMap<String, FileFingerprint>>,
    /// Look for one model response instead of collecting a history.
    wanted: Option<&'a live_usage::Wanted>,
}

impl CollectContext<'_> {
    /// Size of a file that this import probably has to upload, from its
    /// metadata alone. Zero for a file that is unchanged since an earlier
    /// import, or older than the selected window.
    fn bytes_to_send(&self, path: &Path) -> u64 {
        let (Ok(meta), Some(modified)) = (fs::metadata(path), conversations::modified(path)) else {
            return 0;
        };
        let at = modified.duration_since(UNIX_EPOCH).unwrap_or_default();
        let unchanged = self
            .resume_scope
            .and_then(|scope| scope.get(&path_key(path)))
            .is_some_and(|saved| {
                (saved.mtime_secs, saved.mtime_nanos) == (at.as_secs(), at.subsec_nanos())
            });
        if unchanged || self.cutoff.is_some_and(|cutoff| modified < cutoff) {
            return 0;
        }
        meta.len()
    }
}

fn collect_jsonl_paths(
    dir: &Path,
    target: CollectTarget<'_>,
    depth: u32,
    out: &mut Vec<PathBuf>,
    coverage: &mut HistoryCoverage,
) {
    let Some(entries) = (depth <= SESSION_FOLDERS_MAX)
        .then(|| fs::read_dir(dir).ok())
        .flatten()
    else {
        coverage.folders_not_read += 1;
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let plain_name = [".zst", ".gz"]
            .iter()
            .find_map(|ext| name.strip_suffix(ext))
            .filter(|plain| plain.ends_with(".jsonl"));
        if path.is_symlink() {
            // A link can lead out of the history folder, or back into it. The scan
            // doesn't follow links either.
            if name.ends_with(".jsonl") {
                coverage.add(Outcome::Excluded);
            } else if path.is_dir() {
                coverage.folders_not_read += 1;
            }
        } else if path.is_dir() {
            collect_jsonl_paths(&path, target, depth + 1, out, coverage);
        } else if name.ends_with(".jsonl") {
            out.push(path);
        } else if let Some(plain) = plain_name
            // Both exist for a moment while an agent compresses a session.
            && !path.with_file_name(plain).exists()
        {
            if matches!(target, CollectTarget::Builtin(Agent::Codex))
                && compressed::plain_name(name).is_some()
            {
                out.push(path);
            } else {
                coverage.add(Outcome::Unsupported);
            }
        } else if name.to_ascii_lowercase().ends_with(".jsonl") {
            // No agent writes such a name, and a record is known by its file name.
            coverage.add(Outcome::Unsupported);
        }
    }
}

fn collect_session_records(
    dir: &Path,
    ctx: &CollectContext<'_>,
    out: &mut CollectedImport,
    depth: u32,
) -> Result<(), String> {
    let mut paths = Vec::new();
    collect_jsonl_paths(dir, ctx.target, depth, &mut paths, &mut out.coverage);
    if paths.is_empty() {
        return Ok(());
    }

    let end_ns = timestamp_ns(ctx.end);
    let start_ns = ctx.cutoff.map(timestamp_ns).unwrap_or(0);

    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, 16)
        .min(paths.len());
    let next_idx = AtomicUsize::new(0);
    let out_lock = Mutex::new(&mut *out);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let aborted = AtomicBool::new(false);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut line_buf = Vec::with_capacity(64 * 1024);
                loop {
                    if aborted.load(Ordering::Acquire) {
                        return;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = paths.get(idx) else {
                        return;
                    };
                    let window = start_ns..=end_ns;
                    let processed = match ctx.target {
                        CollectTarget::Builtin(agent) => process_jsonl_file(
                            dir,
                            path,
                            ctx,
                            agent,
                            window,
                            &mut line_buf,
                            &out_lock,
                        ),
                        CollectTarget::Custom(spec) => process_custom_jsonl_file(
                            path,
                            ctx,
                            &spec.sessions.field_map,
                            window,
                            &mut line_buf,
                            &out_lock,
                        ),
                    };
                    match processed {
                        Ok(outcome) => out_lock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .count(outcome, &path_key(path)),
                        Err(err) => {
                            if let Ok(mut slot) = first_err.lock() {
                                slot.get_or_insert(err);
                            }
                            aborted.store(true, Ordering::Release);
                            return;
                        }
                    }
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod cursor_invariant_tests {
    use super::*;
    use serde_json::json;

    // Exhaustive: build.rs hashes every importer/emitter source file and reports complete coverage so parser edits rotate the checkpoint scope key.
    #[test]
    fn collector_fingerprint_covers_all_importer_sources() {
        assert_eq!(
            env!("GENTRAIL_COLLECTOR_COMPLETE"),
            "1",
            "build.rs collector file list is out of sync with src/"
        );
        assert_eq!(
            env!("GENTRAIL_COLLECTOR_UNLISTED"),
            "",
            "the import uses these engine modules, so add them to a list in build.rs"
        );
        assert_eq!(COLLECTOR_HASH.len(), 16);
        assert!(COLLECTOR_HASH.bytes().all(|b| b.is_ascii_hexdigit()));

        let scope = |collector| checkpoint_scope(collector, ["same"; 7], None, &Scope::User);
        assert_eq!(scope(COLLECTOR_HASH), scope(COLLECTOR_HASH));
        assert_ne!(scope(COLLECTOR_HASH), scope("0000000000000000"));
    }

    // Regression: file_fingerprint must distinguish an in-place rewrite that preserves both byte length and modification timestamp.
    #[test]
    fn file_fingerprint_detects_same_size_same_mtime_content_change()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("session.jsonl");
        let initial = br#"{"type":"session","id":"sess-aaaa","cwd":"/work"}"#;
        fs::write(&path, initial)?;
        let meta1 = fs::metadata(&path)?;
        let mtime = meta1.modified()?;
        let fp1 = file_fingerprint(&path, &meta1, 2).ok_or("missing fp1")?;

        // Overwrite with identical byte length and restore the exact mtime.
        let mutated = br#"{"type":"session","id":"sess-bbbb","cwd":"/work"}"#;
        assert_eq!(initial.len(), mutated.len());
        fs::write(&path, mutated)?;
        let file = fs::File::options().write(true).open(&path)?;
        file.set_modified(mtime)?;
        drop(file);

        let meta2 = fs::metadata(&path)?;
        let fp2 = file_fingerprint(&path, &meta2, 2).ok_or("missing fp2")?;
        assert_eq!(fp1.mtime_secs, fp2.mtime_secs);
        assert_eq!(fp1.mtime_nanos, fp2.mtime_nanos);
        assert_eq!(fp1.byte_len, fp2.byte_len);
        assert!(!fingerprint_matches(&fp1, &fp2));
        Ok(())
    }

    #[hegel::test]
    #[allow(clippy::unwrap_used)]
    fn streaming_tool_args_sanitizer_agrees_with_value_sanitizer(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let client = tc.draw(gs::sampled_from(vec!["agy", "claude", "codex", "omp"]));
        let cmd = tc.draw(gs::text().max_size(64));
        let path = tc.draw(gs::text().max_size(64));
        let secret = tc.draw(gs::text().max_size(64));
        let code = tc.draw(gs::text().max_size(128));
        let flag = tc.draw(gs::booleans());
        let count = tc.draw(gs::integers::<i64>().min_value(-100).max_value(1000));
        let raw = json!({
            "command": cmd,
            "path": path,
            "TargetFile": path,
            "CodeContent": code,
            "content": code,
            "api_token": secret,
            "nested": { "ignored": true },
            "flag": flag,
            "count": count,
            "empty": null,
        });
        let expected = sanitize_tool_args(client, &raw);
        let bytes = serde_json::to_vec(&raw).unwrap();
        let actual = pii::sanitize_tool_args_from_reader(client, bytes.as_slice());
        assert_eq!(actual, expected);
        assert_eq!(
            sanitize_tool_args_from_slice(client, bytes.as_slice()),
            expected
        );
    }

    // Integration: Stream-sanitize a 20 MiB CodeContent tool payload without failing or retaining content.
    #[test]
    fn streaming_tool_args_skips_oversized_content_keys() {
        let huge = "x".repeat(20 << 20);
        let json_str = format!(
            r#"{{"CodeContent":"{huge}","TargetFile":"/home/alice/repo/src/main.rs","Overwrite":true}}"#
        );
        let sanitized = pii::sanitize_tool_args_from_reader("agy", json_str.as_bytes());
        assert_eq!(sanitized["TargetFile"], "~/…");
        assert_eq!(sanitized["Overwrite"], true);
        assert!(sanitized.get("CodeContent").is_none());
    }
}
