//! Stream complete trace units to a bounded queue. Only a session being parsed,
//! in-flight batches and tiny per-file checkpoints need to stay in memory.
use super::{
    CHECKPOINT_FLUSH_EVERY_SESSIONS, CollectContext, CollectedImport, Connection,
    HistoryImportReport, HistoryImportState, ImportOptions, ImportProgress, SessionMeta,
    ThrottleState, build_otlp_envelope_parts, bulk_http_agent, collect, compress_batch_gzip,
    epoch_scope_key, receipts, save_import_state, send_batch_with_retry,
};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};

struct Session {
    meta: SessionMeta,
    remaining: AtomicUsize,
}

#[derive(Default)]
struct Batch {
    index: usize,
    spans: Vec<Vec<u8>>,
    sessions: Vec<(Arc<Session>, usize)>,
    span_bytes: usize,
}

#[derive(Default)]
struct Totals {
    batches: AtomicUsize,
    spans: AtomicUsize,
    sessions: AtomicUsize,
    scanned: AtomicBool,
}

pub(super) struct Writer {
    sender: SyncSender<Batch>,
    max_spans: usize,
    max_bytes: usize,
    batch: Batch,
    totals: Arc<Totals>,
}

impl Writer {
    pub(super) fn add_session_iter<I>(
        &mut self,
        meta: SessionMeta,
        total_spans: usize,
        units: I,
    ) -> Result<(), String>
    where
        I: IntoIterator<Item = Result<Vec<Vec<u8>>, String>>,
    {
        if total_spans == 0 {
            return Ok(());
        }
        let session = Arc::new(Session {
            meta,
            remaining: AtomicUsize::new(total_spans),
        });
        self.totals.sessions.fetch_add(1, Ordering::Relaxed);
        self.totals.spans.fetch_add(total_spans, Ordering::Relaxed);
        let mut emitted = 0_usize;
        for unit in units {
            let unit = unit?;
            if unit.is_empty() {
                continue;
            }
            emitted += unit.len();
            // Never split an observation root from its tool span.
            let bytes: usize = unit.iter().map(|s| s.len() + 1).sum();
            if !self.batch.spans.is_empty()
                && (self.batch.spans.len() + unit.len() > self.max_spans
                    || self.batch.span_bytes + bytes > self.max_bytes)
            {
                self.flush()?;
            }
            if let Some((current, n)) = self.batch.sessions.last_mut()
                && Arc::ptr_eq(current, &session)
            {
                *n += unit.len();
            } else {
                self.batch.sessions.push((Arc::clone(&session), unit.len()));
            }
            self.batch.span_bytes += bytes;
            self.batch.spans.extend(unit);
        }
        debug_assert_eq!(emitted, total_spans);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        if self.batch.spans.is_empty() {
            return Ok(());
        }
        let mut batch = std::mem::take(&mut self.batch);
        batch.index = self.totals.batches.fetch_add(1, Ordering::AcqRel);
        self.sender
            .send(batch)
            .map_err(|_| "history upload stopped".to_owned())
    }

    pub(super) fn finish(mut self) -> Result<(), String> {
        self.flush()?;
        self.totals.scanned.store(true, Ordering::Release);
        Ok(())
    }
}

#[derive(Default)]
struct State {
    report: HistoryImportReport,
    checkpoints: HistoryImportState,
    dirty: bool,
    unsaved: usize,
    sessions_completed: usize,
    active_epoch: Option<u64>,
    epoch_reset: bool,
    error: Option<String>,
}

pub(super) struct Upload<'a> {
    pub home: &'a Path,
    pub conn: &'a Connection,
    pub options: &'a ImportOptions,
    pub on_progress: Option<&'a (dyn Fn(ImportProgress) + Sync)>,
    pub scope_base: &'a str,
    pub initial_epoch: Option<u64>,
    pub window_start: Option<Duration>,
    pub started: Instant,
}

impl Upload<'_> {
    fn progress(&self, state: &State, totals: &Totals, throttle: &ThrottleState, throttled: bool) {
        let Some(cb) = self.on_progress else { return };
        let scanned = totals.scanned.load(Ordering::Acquire);
        cb(ImportProgress {
            batches_completed: state.report.batches_sent,
            batches_total: if scanned {
                totals.batches.load(Ordering::Acquire)
            } else {
                0
            },
            spans_submitted: state.report.spans_submitted,
            spans_accepted: state.report.spans_accepted,
            spans_total: if scanned {
                totals.spans.load(Ordering::Acquire)
            } else {
                0
            },
            sessions_completed: state.sessions_completed,
            sessions_resumed: state.report.sessions_skipped_resumed,
            sessions_total: totals.sessions.load(Ordering::Acquire),
            retries: throttle.retries.load(Ordering::Acquire),
            throttled,
            elapsed_ms: self.started.elapsed().as_millis() as u64,
        });
    }

    fn save(&self, state: &mut State) -> Result<(), String> {
        if state.dirty {
            save_import_state(self.home, &state.checkpoints)?;
            state.dirty = false;
            state.unsaved = 0;
        }
        Ok(())
    }

    fn record(
        &self,
        state: &mut State,
        batch: Batch,
        receipt: receipts::Receipt,
        bytes: usize,
    ) -> Result<(), String> {
        // Detect server-side history resets mid-import before counting or
        // checkpointing the batch. Never persist a cursor without a verified
        // server trace epoch.
        match (state.active_epoch, receipt.trace_epoch) {
            (Some(expected), Some(got)) if expected != got => {
                let stale_key = epoch_scope_key(self.scope_base, expected);
                if state.checkpoints.remove(&stale_key).is_some() {
                    state.dirty = true;
                }
                state.epoch_reset = true;
                return Err("Server trace history was reset during import".into());
            }
            (Some(expected), None) => {
                let stale_key = epoch_scope_key(self.scope_base, expected);
                if state.checkpoints.remove(&stale_key).is_some() {
                    state.dirty = true;
                }
                state.epoch_reset = true;
                return Err("Server trace epoch disappeared during import".into());
            }
            (None, Some(got)) => {
                state.active_epoch = Some(got);
            }
            (Some(_), Some(_)) | (None, None) => {}
        }
        let report = &mut state.report;
        report.spans_submitted += batch.spans.len();
        report.spans_accepted += receipt.accepted;
        report.spans_rejected += receipt.rejected;
        report.spans_unverified += receipt.unverified;
        report.compressed_bytes_sent += bytes;
        if let Some((created, replayed)) = receipt.writes
            && (report.batches_sent == 0 || report.spans_created.is_some())
        {
            *report.spans_created.get_or_insert(0) += created;
            *report.spans_replayed.get_or_insert(0) += replayed;
        } else {
            report.spans_created = None;
            report.spans_replayed = None;
        }
        report.batches_sent += 1;
        // Partial success does not say *which* spans landed. Leave every
        // affected session pending, including any spanning multiple batches.
        if receipt.accepted != batch.spans.len() {
            return Ok(());
        }
        let Some(epoch) = state.active_epoch else {
            for (session, count) in batch.sessions {
                if session.remaining.fetch_sub(count, Ordering::AcqRel) == count {
                    state.sessions_completed += 1;
                }
            }
            return Ok(());
        };
        let scope_key = epoch_scope_key(self.scope_base, epoch);
        for (session, count) in batch.sessions {
            if session.remaining.fetch_sub(count, Ordering::AcqRel) != count {
                continue;
            }
            state.sessions_completed += 1;
            if (self.options.resume || self.options.reset_cursor)
                && let Some(mut fp) = session.meta.fingerprint.clone()
            {
                fp.window_start = self.window_start;
                state
                    .checkpoints
                    .entry(scope_key.clone())
                    .or_default()
                    .insert(session.meta.path_key.clone(), fp);
                state.unsaved += 1;
                state.dirty = true;
            }
        }
        if state.unsaved >= CHECKPOINT_FLUSH_EVERY_SESSIONS {
            self.save(state)?;
        }
        Ok(())
    }

    pub fn run(
        self,
        ctx: &CollectContext<'_>,
        checkpoints: HistoryImportState,
        dirty: bool,
    ) -> Result<(HistoryImportReport, CollectedImport), String> {
        let (prefix, suffix) = build_otlp_envelope_parts(self.conn)?;
        let trace_url = self.conn.trace_url();
        let auth = format!("Bearer {}", self.conn.api_key);
        let concurrency = self.options.concurrency.clamp(1, 16);
        let (sender, receiver) = mpsc::sync_channel::<Batch>(concurrency);
        let receiver = Arc::new(Mutex::new(receiver));
        let totals = Arc::new(Totals::default());
        let throttle = ThrottleState::new();
        let state = Mutex::new(State {
            checkpoints,
            dirty,
            active_epoch: self.initial_epoch,
            ..State::default()
        });
        let max_bytes = match self.options.batch_bytes {
            0 => 256 * 1024,
            size => size.min(8 * 1024 * 1024),
        };
        let writer = Writer {
            sender,
            max_spans: self.options.batch_spans.clamp(1, 1000),
            max_bytes: max_bytes.saturating_sub(prefix.len() + suffix.len()),
            batch: Batch::default(),
            totals: Arc::clone(&totals),
        };
        let lock = || state.lock().unwrap_or_else(|err| err.into_inner());
        let worker = |receiver: Arc<Mutex<mpsc::Receiver<Batch>>>| -> Result<(), String> {
            let http = bulk_http_agent();
            while !throttle.abort.load(Ordering::Acquire) {
                let next = receiver.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(batch) = next else { break };
                let body = compress_batch_gzip(&prefix, &suffix, &batch.spans)?;
                let Some(receipt) = send_batch_with_retry(
                    &http,
                    &trace_url,
                    &auth,
                    &body,
                    batch.spans.len(),
                    batch.index,
                    self.options,
                    &throttle,
                    || self.progress(&lock(), &totals, &throttle, true),
                )?
                else {
                    break;
                };
                let mut guard = lock();
                self.record(&mut guard, batch, receipt, body.len())?;
                self.progress(&guard, &totals, &throttle, throttle.is_throttled());
            }
            Ok(())
        };
        let collected = std::thread::scope(|scope| {
            for _ in 0..concurrency {
                let receiver = Arc::clone(&receiver);
                let throttle = &throttle;
                scope.spawn(move || {
                    if let Err(e) = worker(receiver) {
                        throttle.abort.store(true, Ordering::Release);
                        lock().error.get_or_insert(e);
                    }
                });
            }
            // Dropping the last worker must also unblock a full producer queue.
            drop(receiver);
            let result = collect(self.home, ctx, Some(writer));
            if result.is_err() {
                throttle.abort.store(true, Ordering::Release);
            }
            result
        });
        let mut state = lock();
        self.save(&mut state)?;
        let collected = match state.error.take().map_or(collected, Err) {
            Ok(collected) => collected,
            Err(error) => {
                // All workers have now finished. A lost response is ambiguous,
                // so the final snapshot only includes confirmed server counts.
                self.progress(&state, &totals, &throttle, false);
                if state.epoch_reset {
                    return Err(format!(
                        "{error}. Import interrupted. Re-run to import cleanly."
                    ));
                }
                let retry = if self.options.resume && !self.options.reset_cursor {
                    "Retry with the same options to resume."
                } else {
                    "Retry without --reset-cursor or --no-resume to use saved progress."
                };
                let confirmed = state.report.spans_accepted;
                let sessions = state.sessions_completed;
                let span_label = if confirmed == 1 { "span" } else { "spans" };
                let session_label = if sessions == 1 { "session" } else { "sessions" };
                return Err(format!(
                    "{error}. Import interrupted. {confirmed} {span_label} confirmed, {sessions} {session_label} completed this run. {retry}"
                ));
            }
        };
        state.report.sessions_skipped_resumed = collected.sessions_skipped_resumed;
        state.report.retries = throttle.retries.load(Ordering::Acquire);
        if state.report.batches_sent > 0 {
            self.progress(&state, &totals, &throttle, false);
        }
        Ok((std::mem::take(&mut state.report), collected))
    }
}
