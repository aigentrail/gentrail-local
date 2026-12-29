//! Bulk OTLP batch encoder, adaptive retry/throttle state, and backoff timing.

use super::{Connection, ImportOptions, OtlpWireFormat, otlp_proto, receipts};
use serde_json::Value;
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) struct ThrottleState {
    pause_until: Mutex<Instant>,
    pub(super) abort: AtomicBool,
    pub(super) retries: AtomicUsize,
}

impl ThrottleState {
    pub(super) fn new() -> Self {
        Self {
            pause_until: Mutex::new(Instant::now()),
            abort: AtomicBool::new(false),
            retries: AtomicUsize::new(0),
        }
    }

    pub(super) fn pause_until(&self) -> Instant {
        *self.pause_until.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn is_throttled(&self) -> bool {
        self.pause_until() > Instant::now()
    }

    pub(super) fn advance_pause(&self, delay: Duration) {
        if delay.is_zero() {
            return;
        }
        let target = Instant::now() + delay;
        let mut guard = self.pause_until.lock().unwrap_or_else(|e| e.into_inner());
        if target > *guard {
            *guard = target;
        }
    }

    pub(super) fn wait_if_paused(&self) -> bool {
        loop {
            if self.abort.load(Ordering::Acquire) {
                return false;
            }
            let target = *self.pause_until.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if target <= now {
                return true;
            }
            let step = target
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            std::thread::sleep(step);
        }
    }

    pub(super) fn sleep_interruptible(&self, delay: Duration) -> bool {
        if delay.is_zero() {
            return !self.abort.load(Ordering::Acquire);
        }
        let deadline = Instant::now() + delay;
        loop {
            if self.abort.load(Ordering::Acquire) {
                return false;
            }
            let now = Instant::now();
            if deadline <= now {
                return true;
            }
            let step = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            std::thread::sleep(step);
        }
    }
}

pub(super) fn parse_retry_after_delay(
    header_val: Option<&str>,
    body: &[u8],
    retry_base_ms: u64,
    attempt: u32,
) -> Duration {
    if let Some(secs) = header_val.and_then(|v| v.trim().parse::<u64>().ok()) {
        return Duration::from_secs(secs.min(30));
    }
    if let Ok(val) = serde_json::from_slice::<Value>(body)
        && let Some(raw) = val.get("retry_after_seconds")
    {
        if let Some(secs) = raw.as_u64() {
            return Duration::from_secs(secs.min(30));
        }
        if let Some(secs_f) = raw.as_f64()
            && secs_f.is_finite()
            && secs_f >= 0.0
        {
            return Duration::from_secs_f64(secs_f.min(30.0));
        }
        if let Some(secs) = raw.as_str().and_then(|s| s.trim().parse::<u64>().ok()) {
            return Duration::from_secs(secs.min(30));
        }
    }
    let ms = retry_base_ms
        .saturating_mul(1u64 << attempt.min(10))
        .min(30_000);
    Duration::from_millis(ms)
}

pub(super) fn backoff_delay(base_ms: u64, attempt: u32, salt: usize) -> Duration {
    if base_ms == 0 {
        return Duration::ZERO;
    }
    let exp = base_ms.saturating_mul(1u64 << attempt.min(10)).min(30_000);
    let jitter_range = (exp / 4).max(1);
    let mix = (salt as u64)
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(u64::from(attempt).wrapping_mul(1_442_695_040_888_963_407));
    let jitter = mix % jitter_range;
    Duration::from_millis(exp.saturating_add(jitter).min(30_000))
}

pub(super) fn batch_encoder(
    conn: &Connection,
    format: OtlpWireFormat,
) -> Result<otlp_proto::BatchEncoder, String> {
    let resource = otlp_proto::Resource {
        attributes: vec![
            otlp_proto::kv_str("service.name", "gentrail-local"),
            otlp_proto::kv_str("service.version", env!("CARGO_PKG_VERSION")),
            otlp_proto::kv_str("gentrail.agent_id", &conn.agent_id),
            otlp_proto::kv_str("gentrail.client", &conn.client),
        ],
    };
    let scope = otlp_proto::InstrumentationScope {
        name: "gentrail.guard".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    otlp_proto::BatchEncoder::new(format, resource, scope)
}

/// What the server says about a request with a record that it has from another
/// person, or as another call. It stores none of the request then.
const CONFLICT: &[u8] = b"trace identity conflict";

pub(super) enum Sent {
    Answered(receipts::Receipt),
    /// The server refused the whole batch for one of its records.
    Conflict,
    /// Another request ended the import.
    Stopped,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_batch_with_retry(
    http: &ureq::Agent,
    trace_url: &str,
    auth_header: &str,
    format: OtlpWireFormat,
    gz_body: &[u8],
    span_count: usize,
    batch_idx: usize,
    options: &ImportOptions,
    throttle: &ThrottleState,
    on_throttle: impl Fn(),
) -> Result<Sent, String> {
    for attempt in 0..=options.max_retries {
        if !throttle.wait_if_paused() {
            return Ok(Sent::Stopped);
        }
        let result = http
            .post(trace_url)
            .header("Content-Type", format.content_type())
            .header("Content-Encoding", "gzip")
            .header("Authorization", auth_header)
            .send(gz_body);
        match result {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    return receipts::read(&mut resp, span_count).map(Sent::Answered);
                }
                if status == 429 {
                    let retry_after = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let body = resp
                        .body_mut()
                        .with_config()
                        .limit(16 * 1024)
                        .read_to_vec()
                        .unwrap_or_default();
                    if attempt >= options.max_retries {
                        return Err(format!(
                            "OTLP history import rate limited with HTTP 429 after {} retries",
                            options.max_retries
                        ));
                    }
                    let delay = parse_retry_after_delay(
                        retry_after.as_deref(),
                        &body,
                        options.retry_base_ms,
                        attempt,
                    );
                    throttle.retries.fetch_add(1, Ordering::AcqRel);
                    throttle.advance_pause(delay);
                    on_throttle();
                    continue;
                }
                let body = resp.body_mut().with_config().limit(16 * 1024).read_to_vec();
                if status == 409 && body.is_ok_and(|body| body.trim_ascii() == CONFLICT) {
                    return Ok(Sent::Conflict);
                }
                if matches!(status, 408 | 500 | 502 | 503 | 504) {
                    if attempt >= options.max_retries {
                        return Err(format!(
                            "OTLP history import rejected with HTTP {status} after {} retries",
                            options.max_retries
                        ));
                    }
                    throttle.retries.fetch_add(1, Ordering::AcqRel);
                    let delay = backoff_delay(options.retry_base_ms, attempt, batch_idx);
                    if !throttle.sleep_interruptible(delay) {
                        return Ok(Sent::Stopped);
                    }
                    continue;
                }
                return Err(format!("OTLP history import rejected with HTTP {status}"));
            }
            Err(err) => {
                if attempt >= options.max_retries {
                    return Err(format!(
                        "OTLP history import failed after {} retries: {err}",
                        options.max_retries
                    ));
                }
                throttle.retries.fetch_add(1, Ordering::AcqRel);
                let delay = backoff_delay(options.retry_base_ms, attempt, batch_idx);
                if !throttle.sleep_interruptible(delay) {
                    return Ok(Sent::Stopped);
                }
            }
        }
    }
    Err("OTLP history import exhausted retries".into())
}
