//! Stream complete trace units to a bounded queue. Only a session being parsed,
//! in-flight batches and tiny per-file checkpoints need to stay in memory.
use super::{
    CHECKPOINT_FLUSH_EVERY_SESSIONS, CollectContext, CollectedImport, Connection, HistoryCoverage,
    HistoryImportReport, HistoryImportState, ImportOptions, ImportProgress, SessionMeta,
    ThrottleState, batch_encoder, bulk_http_agent, collect, epoch_scope_key, otlp_proto,
    progress::{SILENT_MS, Speed},
    receipts, save_import_state, send_batch_with_retry,
};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

/// Keeps the clock running while the server is slow or files hold no usage.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

struct Session {
    meta: SessionMeta,
    /// Spans without an answer from the server.
    unanswered: AtomicUsize,
    /// Spans that the server didn't confirm in full.
    remaining: AtomicUsize,
}

#[derive(Default)]
struct Batch {
    index: usize,
    spans: Vec<otlp_proto::Span>,
    span_count: usize,
    sessions: Vec<(Arc<Session>, usize)>,
    span_bytes: usize,
}

#[derive(Default)]
struct Totals {
    batches: AtomicUsize,
    spans: AtomicUsize,
    sessions: AtomicUsize,
    scanned: AtomicBool,
    files: Mutex<Files>,
}

/// What the reader knows about the history files so far.
#[derive(Default)]
struct Files {
    coverage: HistoryCoverage,
    /// Files listed before the first one was read.
    expected: usize,
    /// Bytes to upload per file that wasn't read yet, by path key.
    unread: HashMap<String, u64>,
    unread_bytes: u64,
    read_bytes: u64,
}

impl Files {
    fn read(&mut self, path_key: &str) {
        if let Some(bytes) = self.unread.remove(path_key) {
            self.unread_bytes -= bytes;
            self.read_bytes += bytes;
        }
    }
}

impl Totals {
    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(super) struct Writer {
    sender: SyncSender<Batch>,
    max_spans: usize,
    max_bytes: usize,
    batch: Batch,
    totals: Arc<Totals>,
    refusal: Option<String>,
}

impl Writer {
    pub(super) fn expect_files(&self, found: usize, sizes: impl Iterator<Item = (String, u64)>) {
        let mut files = self.totals.files();
        files.expected = found;
        files.unread = sizes.filter(|(_, bytes)| *bytes > 0).collect();
        files.unread_bytes = files.unread.values().sum();
    }

    pub(super) fn file_done(&self, coverage: HistoryCoverage, path_key: &str) {
        let mut files = self.totals.files();
        files.coverage = coverage;
        files.read(path_key);
    }

    pub(super) fn add_session_iter<I>(
        &mut self,
        meta: SessionMeta,
        total_spans: usize,
        units: I,
    ) -> Result<(), String>
    where
        I: IntoIterator<Item = Vec<otlp_proto::Span>>,
    {
        if total_spans == 0 {
            return Ok(());
        }
        if let Some(reason) = &self.refusal {
            return Err(reason.clone());
        }
        self.totals.files().read(&meta.path_key);
        let session = Arc::new(Session {
            meta,
            unanswered: AtomicUsize::new(total_spans),
            remaining: AtomicUsize::new(total_spans),
        });
        self.totals.sessions.fetch_add(1, Ordering::Relaxed);
        self.totals.spans.fetch_add(total_spans, Ordering::Relaxed);
        let mut emitted = 0_usize;
        for unit in units {
            if unit.is_empty() {
                continue;
            }
            emitted += unit.len();
            // Never split an observation root from its tool span.
            let bytes: usize = unit.iter().map(|s| s.estimated_json_bytes() + 1).sum();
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
            self.batch.span_count += unit.len();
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

    pub(super) fn finish(mut self, coverage: HistoryCoverage) -> Result<(), String> {
        self.flush()?;
        self.totals.files().coverage = coverage;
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
    files_answered: usize,
    speed: Speed,
    open_requests: usize,
    /// The last answer, or the first request that is still open.
    waiting_since: Option<Instant>,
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
    /// Why no session may be uploaded. An import with nothing to send succeeds.
    pub refusal: Option<String>,
}

impl Upload<'_> {
    fn progress(
        &self,
        state: &mut State,
        totals: &Totals,
        throttle: &ThrottleState,
        throttled: bool,
    ) {
        let Some(cb) = self.on_progress else { return };
        let scanned = totals.scanned.load(Ordering::Acquire);
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let sent = state.report.spans_submitted;
        let (now, pause) = (Instant::now(), throttle.pause_until());
        let pause_ms = pause.saturating_duration_since(now).as_millis() as u64;
        let silent_ms = state.waiting_since.map_or(0, |since| {
            now.saturating_duration_since(since.max(pause)).as_millis() as u64
        });
        if pause_ms > 0 || silent_ms >= SILENT_MS {
            // A wait says nothing about the speed after it. Measure again.
            state.speed = Speed::default();
        } else {
            state.speed.record(elapsed_ms, sent);
        }
        let (files, left) = {
            let files = totals.files();
            let known = totals.spans.load(Ordering::Acquire);
            let queued = known.saturating_sub(sent) as f64;
            // Files not read yet probably hold as many spans per byte as the
            // ones before them.
            let left = match (files.unread_bytes, files.read_bytes) {
                (0, _) => Some(queued),
                (_, 0) => None,
                (unread, read) => Some(queued + known as f64 * (unread as f64 / read as f64)),
            };
            let coverage = HistoryCoverage {
                found: if scanned {
                    files.coverage.found
                } else {
                    files.expected.max(files.coverage.found)
                },
                imported: state.files_answered,
                ..files.coverage
            };
            (coverage, left)
        };
        cb(ImportProgress {
            batches_completed: state.report.batches_sent,
            batches_total: if scanned {
                totals.batches.load(Ordering::Acquire)
            } else {
                0
            },
            spans_submitted: state.report.spans_submitted,
            spans_accepted: state.report.spans_accepted,
            spans_rejected: state.report.spans_rejected,
            spans_unverified: state.report.spans_unverified,
            spans_created: state.report.spans_created,
            spans_replayed: state.report.spans_replayed,
            spans_total: if scanned {
                totals.spans.load(Ordering::Acquire)
            } else {
                0
            },
            sessions_completed: state.sessions_completed,
            sessions_resumed: files.already_imported,
            sessions_total: totals.sessions.load(Ordering::Acquire),
            files,
            retries: throttle.retries.load(Ordering::Acquire),
            throttled,
            pause_ms,
            silent_ms,
            left_ms: left.and_then(|spans| state.speed.time_left_ms(spans)),
            elapsed_ms,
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
        state.open_requests -= 1;
        state.waiting_since = (state.open_requests > 0).then(Instant::now);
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
        report.spans_submitted += batch.span_count;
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
        for (session, count) in &batch.sessions {
            if session.unanswered.fetch_sub(*count, Ordering::AcqRel) == *count {
                state.files_answered += 1;
            }
        }
        // Partial success does not say *which* spans landed. Leave every
        // affected session pending, including any spanning multiple batches.
        if receipt.accepted != batch.span_count {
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
        let encoder = batch_encoder(self.conn, self.options.wire_format)?;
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
            max_bytes: max_bytes.saturating_sub(encoder.overhead_bytes()),
            batch: Batch::default(),
            totals: Arc::clone(&totals),
            refusal: self.refusal.clone(),
        };
        let lock = || state.lock().unwrap_or_else(|err| err.into_inner());
        let worker = |receiver: Arc<Mutex<mpsc::Receiver<Batch>>>| -> Result<(), String> {
            let http = bulk_http_agent();
            while !throttle.abort.load(Ordering::Acquire) {
                let next = receiver.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(mut batch) = next else { break };
                let body = encoder.gzip(std::mem::take(&mut batch.spans))?;
                {
                    let mut state = lock();
                    state.open_requests += 1;
                    state.waiting_since.get_or_insert_with(Instant::now);
                }
                let Some(receipt) = send_batch_with_retry(
                    &http,
                    &trace_url,
                    &auth,
                    encoder.format(),
                    &body,
                    batch.span_count,
                    batch.index,
                    self.options,
                    &throttle,
                    || self.progress(&mut lock(), &totals, &throttle, true),
                )?
                else {
                    break;
                };
                let mut guard = lock();
                self.record(&mut guard, batch, receipt, body.len())?;
                self.progress(&mut guard, &totals, &throttle, throttle.is_throttled());
            }
            Ok(())
        };
        let upload = || {
            std::thread::scope(|scope| {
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
            })
        };
        let collected = std::thread::scope(|scope| {
            // Dropped when the upload ends, even by a panic. That ends the clock.
            let (_running, stopped) = mpsc::channel::<()>();
            if self.on_progress.is_some() {
                scope.spawn(|| {
                    let stopped = stopped;
                    while stopped.recv_timeout(PROGRESS_EVERY) == Err(RecvTimeoutError::Timeout) {
                        self.progress(&mut lock(), &totals, &throttle, throttle.is_throttled());
                    }
                });
            }
            upload()
        });
        let mut state = lock();
        self.save(&mut state)?;
        let collected = match state.error.take().map_or(collected, Err) {
            Ok(collected) => collected,
            Err(error) => {
                // All workers have now finished. A lost response is ambiguous,
                // so the final snapshot only includes confirmed server counts.
                self.progress(&mut state, &totals, &throttle, false);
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
            self.progress(&mut state, &totals, &throttle, false);
        }
        Ok((std::mem::take(&mut state.report), collected))
    }
}
