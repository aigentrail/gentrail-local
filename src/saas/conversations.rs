//! Import native Antigravity conversations through the same bounded uploader,
//! redaction, event window and checkpoints as line-based transcripts.
use super::{
    CollectContext, CollectedImport, FileFingerprint, SessionMeta, ToolOutcome,
    build_tool_observation_spans, build_usage_record_span, fingerprint_matches,
    hash_file_head_tail, hex_id, sanitize_tool_args, timestamp_ns,
};
use crate::{
    agy::{self, AgyExtractedSession},
    agy_database,
    scope::Scope,
};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// A live database keeps recent rows in its write-ahead log, so a change to
/// either file must invalidate the checkpoint.
fn wal(path: &Path) -> Option<fs::Metadata> {
    if path.extension().and_then(|e| e.to_str()) != Some("db") {
        return None;
    }
    fs::metadata(path.with_extension("db-wal")).ok()
}

pub(super) fn modified(path: &Path) -> Option<SystemTime> {
    let base = fs::metadata(path).and_then(|m| m.modified()).ok();
    base.max(wal(path).and_then(|m| m.modified().ok()))
}

fn fingerprint(path: &Path) -> Option<FileFingerprint> {
    let mtime = modified(path)?.duration_since(UNIX_EPOCH).ok()?;
    let len = fs::metadata(path).ok()?.len();
    let wal_path = (path.extension().and_then(|e| e.to_str()) == Some("db"))
        .then(|| path.with_extension("db-wal"));
    let wal_len = wal(path).map_or(0, |m| m.len());
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest as _;
    hasher.update(hash_file_head_tail(path, len)?.as_bytes());
    if let Some(ref wp) = wal_path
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
    if path.extension().and_then(|e| e.to_str()) == Some("db") {
        return agy_database::extract_session_from_db(path, fallback_ns, parse_args);
    }
    let file = fs::File::open(path).map_err(|_| "cannot open a conversation")?;
    let mut incomplete = false;
    let steps: Vec<_> = BufReader::new(file)
        .split(b'\n')
        .map_while(|line| {
            incomplete |= line.is_err();
            line.ok()
        })
        .filter_map(|line| agy::decode_step_json(&line))
        .collect();
    let (tool_calls, usage_records) =
        agy::extract_steps_for_import(steps, fallback_ns, &[], parse_args);
    Ok(AgyExtractedSession {
        session_id: path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("session")
            .to_owned(),
        tool_calls,
        usage_records,
        incomplete,
    })
}

pub(super) fn collect(
    dir: &Path,
    ctx: &CollectContext<'_>,
    out: &mut CollectedImport,
) -> Result<(), String> {
    // These records have no project directory. Never guess that a conversation
    // belongs to the selected repository.
    if !matches!(ctx.scope, Scope::User) {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    // Conversations are immediate children. Subdirectories hold attachments and
    // backups, whose copied usage records would be counted twice.
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();

    let end_ns = timestamp_ns(ctx.end);
    let start_ns = ctx.cutoff.map_or(0, timestamp_ns);
    let selected = |at_ns: u64| at_ns >= start_ns && at_ns <= end_ns;
    for path in paths {
        if !matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("db" | "jsonl")
        ) || !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
        {
            continue;
        }
        let path_text = path.display().to_string();
        let path_key = hex_id(&path_text, 32);
        // Read the fingerprint first: rows appended during the scan then leave
        // the checkpoint stale and are picked up by the next import.
        let current = fingerprint(&path);
        if let Some(fp) = &current
            && let Some(saved) = ctx.resume_scope.and_then(|scope| scope.get(&path_key))
            && fingerprint_matches(saved, fp)
        {
            out.sessions_skipped_resumed += 1;
            continue;
        }
        let fallback_ns = modified(&path).map_or(0, timestamp_ns);
        // One damaged conversation must not block every other one, but it must
        // not disappear from the report either.
        let Ok(session) = read(&path, fallback_ns, ctx.collect_spans && !ctx.strip_args) else {
            out.sessions_incomplete += 1;
            continue;
        };
        out.sessions_incomplete += usize::from(session.incomplete);

        let mut contains_future = false;
        let mut units = Vec::new();
        let mut usage_count = 0;
        let mut tool_count = 0;
        for usage in &session.usage_records {
            contains_future |= usage.at_ns > end_ns;
            if !selected(usage.at_ns) {
                continue;
            }
            usage_count += 1;
            if !ctx.collect_spans {
                continue;
            }
            let key = format!("import:{path_text}#{}", usage.record_key);
            let group = usage
                .prompt
                .map_or_else(|| key.clone(), |index| format!("prompt:{index}"));
            let span = build_usage_record_span(
                ctx.agent_id,
                ctx.client_name,
                &session.session_id,
                &key,
                &hex_id(&format!("{}\0{group}", session.session_id), 16),
                &usage.model,
                usage.input_tokens,
                usage.output_tokens,
                usage.cache_read_tokens,
                0,
                0,
                usage.at_ns,
                false,
            );
            units.push(vec![encode(&span)?]);
        }
        for call in &session.tool_calls {
            contains_future |= call.at_ns > end_ns;
            if !selected(call.at_ns) {
                continue;
            }
            tool_count += 1;
            if !ctx.collect_spans {
                continue;
            }
            let args = if ctx.strip_args {
                json!({})
            } else {
                sanitize_tool_args(ctx.client_name, &call.raw_args)
            };
            let [root, tool] = build_tool_observation_spans(
                ctx.agent_id,
                ctx.client_name,
                &session.session_id,
                &call.call_id,
                &call.tool_name,
                &args,
                call.failed
                    .map_or(ToolOutcome::Unknown, ToolOutcome::result),
                call.at_ns,
                &[],
            );
            units.push(vec![encode(&root)?, encode(&tool)?]);
        }
        out.usage_records_found += usage_count;
        out.tool_calls_found += tool_count;
        if usage_count + tool_count == 0 {
            continue;
        }
        out.sessions_found += 1;
        if !units.is_empty() {
            let spans_accepted = units.iter().map(Vec::len).sum();
            out.add_session(
                SessionMeta {
                    path_key,
                    fingerprint: current
                        .filter(|_| !contains_future && !session.incomplete)
                        .map(|fp| FileFingerprint {
                            spans_accepted,
                            ..fp
                        }),
                },
                units,
            )?;
        }
    }
    Ok(())
}

fn encode(span: &serde_json::Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(span).map_err(|e| format!("serialize history span: {e}"))
}
