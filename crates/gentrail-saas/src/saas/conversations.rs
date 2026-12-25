//! Import native Antigravity conversations through the same bounded uploader,
//! redaction, event window and checkpoints as line-based transcripts.
use super::{
    CollectContext, CollectedImport, FileFingerprint, HistoryCoverage, Outcome, SessionMeta,
    SubagentMeta, TokenCounts, ToolResult, attribution::project_attr, build_tool_observation_spans,
    build_usage_record_span, clean_session_ref, fingerprint_matches, hash_file_head_tail, hex_id,
    path_key, timestamp_ns,
};
use gentrail_core::{
    agy::{AgyExtractedSession, AgyImportAccumulator},
    agy_database,
    scope::Scope,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const META_FILE_BYTES_MAX: u64 = 1 << 20;
const BRAIN_DIRS_MAX: usize = 4096;

fn read_small_regular_json(path: &Path) -> Option<Value> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > META_FILE_BYTES_MAX {
        return None;
    }
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Build `child_conversation_id -> parent_conversation_id` from Antigravity's
/// sibling `brain/<parent>/.system_generated/{subagents/*.json,swarm/members.json}`
/// records so child subagent/swarm DBs fold into their parent session cleanly.
fn load_agy_subagent_parents(conversations_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(brain_dir) = conversations_dir.parent().map(|p| p.join("brain")) else {
        return map;
    };
    if !fs::symlink_metadata(&brain_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        return map;
    }
    let Ok(entries) = fs::read_dir(&brain_dir) else {
        return map;
    };
    for entry in entries.flatten().take(BRAIN_DIRS_MAX) {
        let parent_dir = entry.path();
        if !fs::symlink_metadata(&parent_dir)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            continue;
        }
        let Some(parent_id) = entry.file_name().to_str().and_then(clean_session_ref) else {
            continue;
        };
        let sys_dir = parent_dir.join(".system_generated");
        let sub_dir = sys_dir.join("subagents");
        if fs::symlink_metadata(&sub_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            && let Ok(sub_entries) = fs::read_dir(&sub_dir)
        {
            for sub in sub_entries.flatten().take(256) {
                let p = sub.path();
                if p.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Some(val) = read_small_regular_json(&p)
                    && let Some(child_id) = val
                        .get("conversationId")
                        .or_else(|| val.get("conversation_id"))
                        .and_then(Value::as_str)
                        .and_then(clean_session_ref)
                    && child_id != parent_id
                {
                    map.insert(child_id, parent_id.clone());
                }
            }
        }
        let members_path = sys_dir.join("swarm").join("members.json");
        if let Some(val) = read_small_regular_json(&members_path)
            && let Some(members) = val.get("members").and_then(Value::as_object)
        {
            for (name, member) in members {
                if name == "coordinator"
                    || member.get("role").and_then(Value::as_str) == Some("coordinator")
                {
                    continue;
                }
                if let Some(child_id) = member
                    .get("conversation_id")
                    .or_else(|| member.get("conversationId"))
                    .and_then(Value::as_str)
                    .and_then(clean_session_ref)
                    && child_id != parent_id
                {
                    map.insert(child_id, parent_id.clone());
                }
            }
        }
    }
    map
}

fn resolve_parent_session_id(
    conversations_dir: &Path,
    parent_conv_id: &str,
    cache: &mut BTreeMap<String, String>,
) -> String {
    if let Some(existing) = cache.get(parent_conv_id) {
        return existing.clone();
    }
    let resolved = ["db", "sqlite", "sqlite3"]
        .into_iter()
        .map(|ext| conversations_dir.join(format!("{parent_conv_id}.{ext}")))
        .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()))
        .and_then(|p| agy_database::read_trajectory_id_for_db(&p))
        .unwrap_or_else(|| parent_conv_id.to_owned());
    cache.insert(parent_conv_id.to_owned(), resolved.clone());
    resolved
}

fn wal_path(path: &Path) -> Option<PathBuf> {
    if !matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("db" | "sqlite" | "sqlite3")
    ) {
        return None;
    }
    let mut os = OsString::from(path.as_os_str());
    os.push("-wal");
    Some(PathBuf::from(os))
}

/// A live database keeps recent rows in its write-ahead log, so a change to
/// either file must invalidate the checkpoint.
fn wal(path: &Path) -> Option<fs::Metadata> {
    fs::metadata(wal_path(path)?).ok()
}

pub(super) fn modified(path: &Path) -> Option<SystemTime> {
    let base = fs::metadata(path).and_then(|m| m.modified()).ok();
    base.max(wal(path).and_then(|m| m.modified().ok()))
}

fn fingerprint(path: &Path) -> Option<FileFingerprint> {
    let mtime = modified(path)?.duration_since(UNIX_EPOCH).ok()?;
    let len = fs::metadata(path).ok()?.len();
    let wp = wal_path(path);
    let wal_len = wal(path).map_or(0, |m| m.len());
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest as _;
    hasher.update(hash_file_head_tail(path, len)?.as_bytes());
    if let Some(ref wp) = wp
        && wal_len > 0
    {
        hasher.update(b":wal:");
        hasher.update(hash_file_head_tail(wp, wal_len)?.as_bytes());
    }
    let digest = hasher.finalize();
    let mut content_hash = String::with_capacity(16);
    for &b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut content_hash, "{b:02x}");
    }
    Some(FileFingerprint {
        mtime_secs: mtime.as_secs(),
        mtime_nanos: mtime.subsec_nanos(),
        byte_len: len.saturating_add(wal_len),
        spans_accepted: 0,
        window_start: None,
        content_hash,
    })
}

fn read(path: &Path, fallback_ns: u64, parse_args: bool) -> Result<AgyExtractedSession, String> {
    if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("db" | "sqlite" | "sqlite3")
    ) {
        return agy_database::extract_session_from_db(path, fallback_ns, parse_args, "agy");
    }
    let file = fs::File::open(path).map_err(|_| "cannot open a conversation")?;
    let mut incomplete = false;
    let mut acc = AgyImportAccumulator::new(fallback_ns, parse_args, "agy");
    for line in BufReader::new(file).split(b'\n') {
        let Ok(raw) = line else {
            incomplete = true;
            break;
        };
        acc.push_json_line(&raw);
    }
    let (tool_calls, usage_records) = acc.finish_without_usage();
    Ok(AgyExtractedSession {
        session_id: path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("session")
            .to_owned(),
        cascade_id: None,
        has_parent_refs: false,
        tool_calls,
        usage_records,
        incomplete,
    })
}

/// Another format in the conversations folder. Database side files and copies
/// of a conversation that the importer can read don't count.
fn is_unknown_conversation(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    !name.is_empty()
        && !name.starts_with('.')
        && !["-wal", "-shm", "-journal"]
            .iter()
            .any(|end| name.ends_with(end))
        && !["db", "sqlite", "sqlite3", "jsonl"]
            .iter()
            .any(|ext| path.with_extension(ext).exists())
}

/// Conversations are immediate children. Subdirectories hold attachments and
/// backups, whose copied usage records would be counted twice.
pub(super) fn list(dir: &Path, coverage: &mut HistoryCoverage) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        coverage.folders_not_read += 1;
        return Vec::new();
    };
    let (mut paths, other): (Vec<PathBuf>, Vec<PathBuf>) = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| fs::symlink_metadata(path).is_ok_and(|m| m.is_file()))
        .partition(|path| {
            matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("db" | "sqlite" | "sqlite3" | "jsonl")
            )
        });
    for _ in other.iter().filter(|path| is_unknown_conversation(path)) {
        coverage.add(Outcome::Unsupported);
    }
    paths.sort();
    paths
}

pub(super) fn collect(
    dir: &Path,
    ctx: &CollectContext<'_>,
    out: &mut CollectedImport,
) -> Result<(), String> {
    let paths = list(dir, &mut out.coverage);
    // These records have no project directory. Never guess that a conversation
    // belongs to the selected repository.
    if !matches!(ctx.scope, Scope::User) {
        for path in &paths {
            out.count(Outcome::Excluded, &path_key(path));
        }
        return Ok(());
    }
    if paths.is_empty() {
        return Ok(());
    }

    let subagent_parents = load_agy_subagent_parents(dir);
    let parent_session_cache = std::sync::Mutex::new(BTreeMap::new());
    let end_ns = timestamp_ns(ctx.end);
    let start_ns = ctx.cutoff.map_or(0, timestamp_ns);
    let selected = |at_ns: u64| at_ns >= start_ns && at_ns <= end_ns;

    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, 16)
        .min(paths.len());
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let out_lock = std::sync::Mutex::new(&mut *out);
    let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let aborted = std::sync::atomic::AtomicBool::new(false);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if aborted.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(path) = paths.get(idx) else {
                        return;
                    };
                    let path_text = path.display().to_string();
                    let path_key = path_key(path);
                    // Read the fingerprint first: rows appended during the scan then leave
                    // the checkpoint stale and are picked up by the next import.
                    let current = fingerprint(path);
                    if let Some(fp) = &current
                        && let Some(saved) = ctx.resume_scope.and_then(|scope| scope.get(&path_key))
                        && fingerprint_matches(saved, fp)
                    {
                        if let Ok(mut guard) = out_lock.lock() {
                            guard.skip(saved);
                            guard.count(Outcome::AlreadyImported, &path_key);
                        }
                        continue;
                    }
                    let fallback_ns = modified(path).map_or(0, timestamp_ns);
                    let Ok(session) = read(path, fallback_ns, ctx.collect_spans && !ctx.strip_args)
                    else {
                        if let Ok(mut guard) = out_lock.lock() {
                            guard.sessions_incomplete += 1;
                            guard.count(Outcome::Failed, &path_key);
                        }
                        continue;
                    };

                    let mut contains_future = false;
                    let mut usage_count = 0_usize;
                    let mut tool_count = 0_usize;
                    for usage in &session.usage_records {
                        contains_future |= usage.at_ns > end_ns;
                        if selected(usage.at_ns) {
                            usage_count += 1;
                        }
                    }
                    for call in &session.tool_calls {
                        contains_future |= call.at_ns > end_ns;
                        if selected(call.at_ns) {
                            tool_count += 1;
                        }
                    }

                    let mut units_opt = None;
                    let total_spans = usage_count + tool_count * 2;
                    if usage_count + tool_count > 0 && ctx.collect_spans {
                        let file_stem = path.file_stem().and_then(|s| s.to_str());
                        let parent_conv_id = session
                            .cascade_id
                            .as_deref()
                            .and_then(|cid| subagent_parents.get(cid))
                            .or_else(|| file_stem.and_then(|stem| subagent_parents.get(stem)))
                            .or_else(|| subagent_parents.get(&session.session_id))
                            .cloned();
                        let resolved_parent = parent_conv_id.as_deref().map(|pid| {
                            let mut cache = parent_session_cache
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            resolve_parent_session_id(dir, pid, &mut cache)
                        });
                        let is_subagent = resolved_parent.is_some() || session.has_parent_refs;
                        let effective_session_id =
                            resolved_parent.as_deref().unwrap_or(&session.session_id);
                        let child_session_id =
                            if is_subagent && effective_session_id != session.session_id {
                                Some(session.session_id.clone())
                            } else {
                                None
                            };
                        let subagent_meta = SubagentMeta {
                            is_subagent,
                            is_advisor: false,
                            parent_session_id: resolved_parent.clone(),
                            child_session_id,
                            parent_tool_call_id: None,
                        };
                        let project = project_attr(ctx.project_names, ctx.home, None);
                        let mut encoded_units = Vec::with_capacity(usage_count + tool_count);
                        let mut encode_err = None;
                        for usage in session
                            .usage_records
                            .iter()
                            .filter(|usage| selected(usage.at_ns))
                        {
                            let key = format!("import:{path_text}#{}", usage.record_key);
                            let group = usage
                                .prompt
                                .map_or_else(|| key.clone(), |index| format!("prompt:{index}"));
                            let span = build_usage_record_span(
                                ctx.agent_id,
                                ctx.client_name,
                                effective_session_id,
                                &key,
                                &hex_id(&format!("{}\0{group}", session.session_id), 16),
                                &usage.model,
                                TokenCounts {
                                    input: Some(usage.input_tokens),
                                    output: Some(usage.output_tokens),
                                    cache_read: Some(usage.cache_read_tokens),
                                    cache_write_5m: Some(0),
                                    cache_write_1h: Some(0),
                                },
                                usage.at_ns,
                                &subagent_meta,
                                project.clone(),
                            );
                            match encode(&span) {
                                Ok(bytes) => encoded_units.push(vec![bytes]),
                                Err(err) => {
                                    encode_err = Some(err);
                                    break;
                                }
                            }
                        }
                        if encode_err.is_none() {
                            for call in session
                                .tool_calls
                                .iter()
                                .filter(|call| selected(call.at_ns))
                            {
                                let [root, tool] = build_tool_observation_spans(
                                    ctx.agent_id,
                                    ctx.client_name,
                                    effective_session_id,
                                    &call.call_id,
                                    &call.tool_name,
                                    &call.args,
                                    call.failed.map_or_else(ToolResult::default, |failed| {
                                        ToolResult::new(failed, call.characters)
                                    }),
                                    call.at_ns,
                                    &subagent_meta,
                                );
                                match (encode(&root), encode(&tool)) {
                                    (Ok(r), Ok(t)) => encoded_units.push(vec![r, t]),
                                    (Err(err), _) | (_, Err(err)) => {
                                        encode_err = Some(err);
                                        break;
                                    }
                                }
                            }
                        }
                        if let Some(err) = encode_err {
                            if let Ok(mut slot) = first_err.lock() {
                                slot.get_or_insert(err);
                            }
                            aborted.store(true, std::sync::atomic::Ordering::Release);
                            return;
                        }
                        units_opt = Some(encoded_units);
                    }

                    let mut guard = out_lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard.sessions_incomplete += usize::from(session.incomplete);
                    guard.usage_records_found += usage_count;
                    guard.tool_calls_found += tool_count;
                    if usage_count + tool_count == 0 {
                        let outcome = if session.incomplete {
                            Outcome::Failed
                        } else {
                            Outcome::Excluded
                        };
                        guard.count(outcome, &path_key);
                        continue;
                    }
                    guard.count(Outcome::Imported, &path_key);
                    guard.sessions_found += 1;
                    if let Some(encoded_units) = units_opt
                        && let Err(err) = guard.add_session_iter(
                            SessionMeta {
                                path_key,
                                fingerprint: current
                                    .filter(|_| !contains_future && !session.incomplete)
                                    .map(|fp| FileFingerprint {
                                        spans_accepted: total_spans,
                                        ..fp
                                    }),
                            },
                            total_spans,
                            encoded_units.into_iter().map(Ok),
                        )
                    {
                        if let Ok(mut slot) = first_err.lock() {
                            slot.get_or_insert(err);
                        }
                        aborted.store(true, std::sync::atomic::Ordering::Release);
                        return;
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

fn encode(span: &serde_json::Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(span).map_err(|e| format!("serialize history span: {e}"))
}
