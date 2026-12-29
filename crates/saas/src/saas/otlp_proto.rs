//! Typed OTLP trace spans encoded directly as either OTLP/HTTP JSON or binary
//! protobuf without intermediate `serde_json::Value` trees. Messages and field
//! tags follow `opentelemetry/proto/collector/trace/v1/trace_service.proto`.
use serde::ser::{Serialize, SerializeMap, SerializeStruct, Serializer};
use sha2::{Digest, Sha256};
use std::io::Write;

/// Serialization of history batches posted to `/v1/traces`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OtlpWireFormat {
    /// `application/json`, accepted by every Gentrail ingest endpoint.
    #[default]
    Json,
    /// `application/x-protobuf`, the OTLP/HTTP default encoding.
    Protobuf,
}

impl OtlpWireFormat {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "protobuf" | "proto" => Ok(Self::Protobuf),
            _ => Err("--otlp-format must be json or protobuf".into()),
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Protobuf => "application/x-protobuf",
        }
    }

    /// An empty export request, which the server answers with its trace epoch.
    pub(super) fn empty_request(self) -> &'static [u8] {
        match self {
            Self::Json => br#"{"resourceSpans":[]}"#,
            // Every field is absent, so the protobuf message has no bytes.
            Self::Protobuf => b"",
        }
    }
}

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
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Resource {
    #[prost(message, repeated, tag = "1")]
    pub attributes: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ScopeSpans {
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    pub spans: Vec<Span>,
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
    #[prost(oneof = "any_value::Value", tags = "1, 2, 3, 4, 5")]
    pub value: Option<any_value::Value>,
}

pub mod any_value {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(string, tag = "1")]
        String(String),
        #[prost(bool, tag = "2")]
        Bool(bool),
        #[prost(int64, tag = "3")]
        Int(i64),
        #[prost(double, tag = "4")]
        Double(f64),
        #[prost(message, tag = "5")]
        Array(super::ArrayValue),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ArrayValue {
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<AnyValue>,
}

pub(super) fn kv_str(key: impl Into<String>, value: impl Into<String>) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::String(value.into())),
        }),
    }
}

pub(super) fn kv_int(key: impl Into<String>, value: i64) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::Int(value)),
        }),
    }
}

pub(super) fn kv_str_array(
    key: impl Into<String>,
    values: impl IntoIterator<Item = impl Into<String>>,
) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::Array(ArrayValue {
                values: values
                    .into_iter()
                    .map(|value| AnyValue {
                        value: Some(any_value::Value::String(value.into())),
                    })
                    .collect(),
            })),
        }),
    }
}

pub(super) fn kv_int_array(
    key: impl Into<String>,
    values: impl IntoIterator<Item = i64>,
) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::Array(ArrayValue {
                values: values
                    .into_iter()
                    .map(|value| AnyValue {
                        value: Some(any_value::Value::Int(value)),
                    })
                    .collect(),
            })),
        }),
    }
}

pub(super) fn id_bytes(seed: &str, size_bytes: usize) -> Vec<u8> {
    let digest = Sha256::digest(seed.as_bytes());
    digest[..size_bytes].to_vec()
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        out.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

pub(super) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[high, low]| Some((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

struct HexSlice<'a>(&'a [u8]);

impl Serialize for HexSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut stack = [0u8; 32];
        if self.0.len() <= 16 {
            for (index, &byte) in self.0.iter().enumerate() {
                stack[index * 2] = HEX_DIGITS[usize::from(byte >> 4)];
                stack[index * 2 + 1] = HEX_DIGITS[usize::from(byte & 0x0f)];
            }
            let len = self.0.len() * 2;
            let text = std::str::from_utf8(&stack[..len]).unwrap_or_default();
            return serializer.serialize_str(text);
        }
        serializer.serialize_str(&hex_encode(self.0))
    }
}

struct DecI64(i64);

impl Serialize for DecI64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 24];
        let text = format_dec_u64(self.0.unsigned_abs(), self.0 < 0, &mut buf);
        serializer.serialize_str(text)
    }
}

struct DecU64(u64);

impl Serialize for DecU64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 24];
        let text = format_dec_u64(self.0, false, &mut buf);
        serializer.serialize_str(text)
    }
}

fn format_dec_u64(mut value: u64, negative: bool, buf: &mut [u8; 24]) -> &str {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    if negative {
        pos -= 1;
        buf[pos] = b'-';
    }
    std::str::from_utf8(&buf[pos..]).unwrap_or("0")
}

impl Serialize for Resource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Resource", 1)?;
        state.serialize_field("attributes", &self.attributes)?;
        state.end()
    }
}

impl Serialize for InstrumentationScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("InstrumentationScope", 2)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("version", &self.version)?;
        state.end()
    }
}

impl Serialize for Status {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let count = if self.message.is_empty() { 1 } else { 2 };
        let mut state = serializer.serialize_struct("Status", count)?;
        if !self.message.is_empty() {
            state.serialize_field("message", &self.message)?;
        }
        state.serialize_field("code", &self.code)?;
        state.end()
    }
}

impl Serialize for ArrayValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ArrayValue", 1)?;
        state.serialize_field("values", &self.values)?;
        state.end()
    }
}

impl Serialize for AnyValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(usize::from(self.value.is_some())))?;
        match &self.value {
            Some(any_value::Value::String(s)) => map.serialize_entry("stringValue", s)?,
            Some(any_value::Value::Bool(b)) => map.serialize_entry("boolValue", b)?,
            Some(any_value::Value::Int(n)) => map.serialize_entry("intValue", &DecI64(*n))?,
            Some(any_value::Value::Double(d)) => map.serialize_entry("doubleValue", d)?,
            Some(any_value::Value::Array(arr)) => map.serialize_entry("arrayValue", arr)?,
            None => {}
        }
        map.end()
    }
}

impl Serialize for KeyValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("KeyValue", 2)?;
        state.serialize_field("key", &self.key)?;
        state.serialize_field("value", &self.value)?;
        state.end()
    }
}

impl Serialize for Span {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields =
            7 + usize::from(!self.parent_span_id.is_empty()) + usize::from(self.status.is_some());
        let mut state = serializer.serialize_struct("Span", fields)?;
        state.serialize_field("traceId", &HexSlice(&self.trace_id))?;
        state.serialize_field("spanId", &HexSlice(&self.span_id))?;
        if !self.parent_span_id.is_empty() {
            state.serialize_field("parentSpanId", &HexSlice(&self.parent_span_id))?;
        }
        state.serialize_field("name", &self.name)?;
        state.serialize_field("kind", &self.kind)?;
        state.serialize_field("startTimeUnixNano", &DecU64(self.start_time_unix_nano))?;
        state.serialize_field("endTimeUnixNano", &DecU64(self.end_time_unix_nano))?;
        if let Some(status) = &self.status {
            state.serialize_field("status", status)?;
        }
        state.serialize_field("attributes", &self.attributes)?;
        state.end()
    }
}

impl Span {
    /// Conservative estimate of OTLP/JSON bytes for batch sizing without
    /// serializing each span twice.
    pub(super) fn estimated_json_bytes(&self) -> usize {
        fn any_bytes(value: &AnyValue) -> usize {
            match &value.value {
                Some(any_value::Value::String(s)) => 20 + s.len(),
                Some(any_value::Value::Bool(_)) => 20,
                Some(any_value::Value::Int(_)) => 36,
                Some(any_value::Value::Double(_)) => 36,
                Some(any_value::Value::Array(arr)) => {
                    28 + arr.values.iter().map(|v| any_bytes(v) + 1).sum::<usize>()
                }
                None => 4,
            }
        }
        let attrs: usize = self
            .attributes
            .iter()
            .map(|kv| 20 + kv.key.len() + kv.value.as_ref().map_or(4, any_bytes))
            .sum();
        200 + self.name.len() + attrs
    }
}

/// Gzipped request bodies for one connection's history batches.
pub(super) enum BatchEncoder {
    Json {
        prefix: Vec<u8>,
        suffix: Vec<u8>,
    },
    Protobuf {
        resource: Resource,
        scope: InstrumentationScope,
    },
}

impl BatchEncoder {
    pub(super) fn new(
        format: OtlpWireFormat,
        resource: Resource,
        scope: InstrumentationScope,
    ) -> Result<Self, String> {
        Ok(match format {
            OtlpWireFormat::Json => {
                let resource = serde_json::to_vec(&resource)
                    .map_err(|e| format!("encode OTLP resource: {e}"))?;
                let scope =
                    serde_json::to_vec(&scope).map_err(|e| format!("encode OTLP scope: {e}"))?;
                let mut prefix = Vec::with_capacity(resource.len() + scope.len() + 64);
                prefix.extend_from_slice(br#"{"resourceSpans":[{"resource":"#);
                prefix.extend_from_slice(&resource);
                prefix.extend_from_slice(br#","scopeSpans":[{"scope":"#);
                prefix.extend_from_slice(&scope);
                prefix.extend_from_slice(br#","spans":"#);
                Self::Json {
                    prefix,
                    suffix: br#"}]}]}"#.to_vec(),
                }
            }
            OtlpWireFormat::Protobuf => Self::Protobuf { resource, scope },
        })
    }

    pub(super) fn format(&self) -> OtlpWireFormat {
        match self {
            Self::Json { .. } => OtlpWireFormat::Json,
            Self::Protobuf { .. } => OtlpWireFormat::Protobuf,
        }
    }

    /// Envelope bytes that every batch carries besides its spans.
    pub(super) fn overhead_bytes(&self) -> usize {
        match self {
            Self::Json { prefix, suffix } => prefix.len() + suffix.len(),
            // Protobuf spans are smaller than their JSON, which bounds batches.
            Self::Protobuf { .. } => 0,
        }
    }

    /// Encode and gzip typed spans directly without an intermediate JSON DOM.
    /// Leaves the spans as they were, because the server can ask for smaller batches.
    pub(super) fn gzip(&self, spans: &mut Vec<Span>) -> Result<Vec<u8>, String> {
        let payload = match self {
            Self::Json { prefix, suffix } => {
                // Serialize into a single contiguous buffer before compressing so
                // flate2 runs once on the batch instead of once per JSON token.
                let mut buf = Vec::with_capacity(
                    prefix.len() + suffix.len() + spans.len().saturating_mul(640),
                );
                buf.extend_from_slice(prefix);
                serde_json::to_writer(&mut buf, spans)
                    .map_err(|e| format!("encode OTLP spans: {e}"))?;
                buf.extend_from_slice(suffix);
                buf
            }
            Self::Protobuf { resource, scope } => {
                let mut request = ExportTraceServiceRequest {
                    resource_spans: vec![ResourceSpans {
                        resource: Some(resource.clone()),
                        scope_spans: vec![ScopeSpans {
                            scope: Some(scope.clone()),
                            spans: std::mem::take(spans),
                        }],
                    }],
                };
                let payload = prost::Message::encode_to_vec(&request);
                *spans = std::mem::take(&mut request.resource_spans[0].scope_spans[0].spans);
                payload
            }
        };
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder
            .write_all(&payload)
            .map_err(|e| format!("gzip OTLP batch: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("finish gzip OTLP batch: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hegel::{TestCase, generators as gs};
    use prost::Message as _;
    use serde_json::{Value, json};

    // Exhaustive: Every span field and attribute variant encodes identically in OTLP/JSON and protobuf.
    #[test]
    fn typed_span_encodes_every_field_for_json_and_protobuf() -> Result<(), String> {
        let span = Span {
            trace_id: (0u8..16).collect(),
            span_id: (0xa0u8..0xa8).collect(),
            parent_span_id: (0xb0u8..0xb8).collect(),
            name: "bash".into(),
            kind: 1,
            start_time_unix_nano: 1_767_225_600_000_000_000,
            end_time_unix_nano: 1_767_225_600_000_000_001,
            status: Some(Status {
                message: String::new(),
                code: 2,
            }),
            attributes: vec![
                kv_str("s", "[EMAIL]"),
                kv_int("i", -42),
                KeyValue {
                    key: "b".into(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::Bool(true)),
                    }),
                },
                KeyValue {
                    key: "d".into(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::Double(0.5)),
                    }),
                },
                KeyValue {
                    key: "a".into(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::Array(ArrayValue {
                            values: vec![
                                AnyValue {
                                    value: Some(any_value::Value::String("x".into())),
                                },
                                AnyValue {
                                    value: Some(any_value::Value::Int(7)),
                                },
                            ],
                        })),
                    }),
                },
            ],
        };
        let decoded = Span::decode(span.encode_to_vec().as_slice()).map_err(|e| e.to_string())?;
        assert_eq!(decoded, span);
        let as_json: Value = serde_json::to_value(&span).map_err(|e| e.to_string())?;
        assert_eq!(
            as_json,
            json!({
                "traceId": "000102030405060708090a0b0c0d0e0f",
                "spanId": "a0a1a2a3a4a5a6a7",
                "parentSpanId": "b0b1b2b3b4b5b6b7",
                "name": "bash",
                "kind": 1,
                "startTimeUnixNano": "1767225600000000000",
                "endTimeUnixNano": "1767225600000000001",
                "status": { "code": 2 },
                "attributes": [
                    { "key": "s", "value": { "stringValue": "[EMAIL]" } },
                    { "key": "i", "value": { "intValue": "-42" } },
                    { "key": "b", "value": { "boolValue": true } },
                    { "key": "d", "value": { "doubleValue": 0.5 } },
                    { "key": "a", "value": { "arrayValue": { "values": [
                        { "stringValue": "x" }, { "intValue": "7" }
                    ] } } }
                ]
            })
        );
        Ok(())
    }

    #[hegel::test]
    fn hex_roundtrip_and_invalid_rejection(tc: TestCase) {
        let bytes = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(32));
        let encoded = hex_encode(&bytes);
        assert_eq!(encoded.len(), bytes.len() * 2);
        assert_eq!(hex_decode(&encoded), Some(bytes));
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(hex_decode("abc"), None);
    }
}
