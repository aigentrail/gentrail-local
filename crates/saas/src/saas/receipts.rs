//! Only the ingest service can attest to writes. HTTP success alone is a
//! transport acknowledgement, including on older servers returning just {}.
use serde_json::Value;
use ureq::http::{HeaderMap, Response};

#[derive(Clone, Copy, Default)]
pub(super) struct Receipt {
    pub accepted: usize,
    pub rejected: usize,
    pub unverified: usize,
    pub writes: Option<(usize, usize)>,
    pub trace_epoch: Option<u64>,
}

fn count(headers: &HeaderMap, key: &str) -> Result<Option<usize>, String> {
    let mut values = headers.get_all(key).iter();
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if values.next().is_none()
        && let Ok(s) = raw.to_str()
        && !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = s.parse()
    {
        return Ok(Some(n));
    }
    Err(format!("invalid OTLP receipt header {key}"))
}

fn epoch(headers: &HeaderMap) -> Result<Option<u64>, String> {
    const KEY: &str = "gentrail-trace-epoch";
    let mut values = headers.get_all(KEY).iter();
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if values.next().is_none()
        && let Ok(s) = raw.to_str()
        && !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = s.parse()
    {
        return Ok(Some(n));
    }
    Err(format!("invalid OTLP receipt header {KEY}"))
}

pub(super) fn read_epoch(resp: &mut Response<ureq::Body>) -> Result<Option<u64>, String> {
    let _ = resp.body_mut().with_config().limit(64 * 1024).read_to_vec();
    epoch(resp.headers())
}

fn rejected(body: &[u8]) -> Result<usize, String> {
    const ERROR: &str = "invalid OTLP partial success receipt";
    if body.is_empty() {
        return Ok(0);
    }
    let doc: Value = serde_json::from_slice(body).map_err(|_| ERROR)?;
    let object = doc.as_object().ok_or(ERROR)?;
    let Some(partial) = object.get("partialSuccess") else {
        if object.is_empty() {
            return Ok(0);
        }
        return Err(ERROR.into());
    };
    let Some(raw) = partial.as_object().ok_or(ERROR)?.get("rejectedSpans") else {
        return Ok(0);
    };
    match raw {
        Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(|_| ERROR.into())
        }
        Value::Number(n) => n
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| ERROR.into()),
        _ => Err(ERROR.into()),
    }
}

pub(super) fn read(resp: &mut Response<ureq::Body>, submitted: usize) -> Result<Receipt, String> {
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()
        .map_err(|_| "could not read OTLP receipt")?;
    let accepted = count(resp.headers(), "gentrail-accepted-spans")?;
    let created = count(resp.headers(), "gentrail-created-spans")?;
    let replayed = count(resp.headers(), "gentrail-replayed-spans")?;
    let trace_epoch = epoch(resp.headers())?;
    let rejected = rejected(&bytes)?;
    let remaining = submitted
        .checked_sub(rejected)
        .ok_or("too many rejected spans in OTLP receipt")?;
    match (accepted, created, replayed) {
        (None, None, None) => Ok(Receipt {
            rejected,
            unverified: remaining,
            trace_epoch,
            ..Receipt::default()
        }),
        (Some(n), created, replayed) if resp.status().as_u16() == 200 && n == remaining => {
            let writes = match (created, replayed) {
                (Some(c), Some(r)) if c.checked_add(r) == Some(n) => Some((c, r)),
                (None, None) => None,
                _ => return Err("inconsistent OTLP write receipt".into()),
            };
            Ok(Receipt {
                accepted: n,
                rejected,
                unverified: 0,
                writes,
                trace_epoch,
            })
        }
        _ => Err("inconsistent OTLP acceptance receipt".into()),
    }
}
