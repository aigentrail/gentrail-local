//! OTLP/HTTP binary protobuf encoding of the spans the importer already builds
//! as OTLP/JSON. Every span crosses one conversion, so both wire formats carry
//! identical attributes, ids and timestamps. Messages and field tags follow
//! `opentelemetry/proto/collector/trace/v1/trace_service.proto`.
use serde_json::Value;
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

// Attribute arrays never nest deeply in emitted spans. Bound recursion anyway.
const ANY_VALUE_DEPTH_MAX: u8 = 4;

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
        resource: &Value,
        scope: &Value,
    ) -> Result<Self, String> {
        Ok(match format {
            OtlpWireFormat::Json => {
                let resource = serde_json::to_vec(resource)
                    .map_err(|e| format!("encode OTLP resource: {e}"))?;
                let scope =
                    serde_json::to_vec(scope).map_err(|e| format!("encode OTLP scope: {e}"))?;
                let mut prefix = Vec::with_capacity(resource.len() + scope.len() + 64);
                prefix.extend_from_slice(br#"{"resourceSpans":[{"resource":"#);
                prefix.extend_from_slice(&resource);
                prefix.extend_from_slice(br#","scopeSpans":[{"scope":"#);
                prefix.extend_from_slice(&scope);
                prefix.extend_from_slice(br#","spans":["#);
                Self::Json {
                    prefix,
                    suffix: br#"]}]}]}"#.to_vec(),
                }
            }
            OtlpWireFormat::Protobuf => Self::Protobuf {
                resource: Resource {
                    attributes: attributes(&resource["attributes"])?,
                },
                scope: InstrumentationScope {
                    name: string_field(scope, "name"),
                    version: string_field(scope, "version"),
                },
            },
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

    /// `spans` holds OTLP/JSON span objects as produced by the collectors.
    pub(super) fn gzip(&self, spans: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        match self {
            Self::Json { prefix, suffix } => {
                encoder
                    .write_all(prefix)
                    .map_err(|e| format!("gzip OTLP prefix: {e}"))?;
                for (index, span) in spans.iter().enumerate() {
                    if index > 0 {
                        encoder
                            .write_all(b",")
                            .map_err(|e| format!("gzip OTLP separator: {e}"))?;
                    }
                    encoder
                        .write_all(span)
                        .map_err(|e| format!("gzip OTLP span: {e}"))?;
                }
                encoder
                    .write_all(suffix)
                    .map_err(|e| format!("gzip OTLP suffix: {e}"))?;
            }
            Self::Protobuf { resource, scope } => {
                let request = ExportTraceServiceRequest {
                    resource_spans: vec![ResourceSpans {
                        resource: Some(resource.clone()),
                        scope_spans: vec![ScopeSpans {
                            scope: Some(scope.clone()),
                            spans: spans
                                .iter()
                                .map(|raw| span_from_json(raw))
                                .collect::<Result<_, _>>()?,
                        }],
                    }],
                };
                encoder
                    .write_all(&prost::Message::encode_to_vec(&request))
                    .map_err(|e| format!("gzip OTLP protobuf: {e}"))?;
            }
        }
        encoder
            .finish()
            .map_err(|e| format!("finish gzip OTLP batch: {e}"))
    }
}

/// Convert one OTLP/JSON span into its protobuf message.
pub(super) fn span_from_json(raw: &[u8]) -> Result<Span, String> {
    let span: Value = serde_json::from_slice(raw).map_err(|e| format!("decode OTLP span: {e}"))?;
    let status = match span.get("status") {
        None | Some(Value::Null) => None,
        Some(status) => Some(Status {
            message: string_field(status, "message"),
            code: small_int(&status["code"], "status code")?,
        }),
    };
    Ok(Span {
        trace_id: hex_bytes(&span["traceId"], 16, "traceId")?,
        span_id: hex_bytes(&span["spanId"], 8, "spanId")?,
        parent_span_id: match span.get("parentSpanId") {
            None | Some(Value::Null) => Vec::new(),
            Some(parent) => hex_bytes(parent, 8, "parentSpanId")?,
        },
        name: string_field(&span, "name"),
        kind: small_int(&span["kind"], "span kind")?,
        start_time_unix_nano: unix_nanos(&span["startTimeUnixNano"])?,
        end_time_unix_nano: unix_nanos(&span["endTimeUnixNano"])?,
        attributes: attributes(&span["attributes"])?,
        status,
    })
}

fn attributes(list: &Value) -> Result<Vec<KeyValue>, String> {
    let Some(items) = list.as_array() else {
        return match list {
            Value::Null => Ok(Vec::new()),
            _ => Err("OTLP attributes must be an array".into()),
        };
    };
    items
        .iter()
        .map(|item| {
            let key = item["key"]
                .as_str()
                .ok_or("OTLP attribute key must be a string")?;
            Ok(KeyValue {
                key: key.to_owned(),
                value: Some(any_value(&item["value"], 0)?),
            })
        })
        .collect()
}

fn any_value(value: &Value, depth: u8) -> Result<AnyValue, String> {
    if depth > ANY_VALUE_DEPTH_MAX {
        return Err("OTLP attribute value nests too deeply".into());
    }
    let Some(object) = value.as_object().filter(|o| o.len() == 1) else {
        return Err("OTLP attribute value must hold exactly one field".into());
    };
    let inner = match object.iter().next().map(|(key, raw)| (key.as_str(), raw)) {
        Some(("stringValue", Value::String(s))) => any_value::Value::String(s.clone()),
        Some(("boolValue", Value::Bool(b))) => any_value::Value::Bool(*b),
        Some(("intValue", raw)) => any_value::Value::Int(
            raw.as_i64()
                .or_else(|| raw.as_str()?.parse().ok())
                .ok_or("OTLP intValue must be a 64-bit integer")?,
        ),
        Some(("doubleValue", raw)) => {
            any_value::Value::Double(raw.as_f64().ok_or("OTLP doubleValue must be a number")?)
        }
        Some(("arrayValue", raw)) => any_value::Value::Array(ArrayValue {
            values: match raw.get("values") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| any_value(item, depth + 1))
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err("OTLP arrayValue.values must be an array".into()),
            },
        }),
        _ => return Err("unsupported OTLP attribute value".into()),
    };
    Ok(AnyValue { value: Some(inner) })
}

fn string_field(object: &Value, key: &str) -> String {
    object[key].as_str().unwrap_or_default().to_owned()
}

fn small_int(value: &Value, label: &str) -> Result<i32, String> {
    match value {
        Value::Null => Ok(0),
        _ => value
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| format!("OTLP {label} must be a 32-bit integer")),
    }
}

// OTLP/JSON encodes fixed64 timestamps as decimal strings.
fn unix_nanos(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .or_else(|| value.as_str()?.parse().ok())
        .ok_or_else(|| "OTLP timestamps must be unsigned nanoseconds".into())
}

fn hex_bytes(value: &Value, size_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("OTLP {label} must be a hex string"))?;
    if text.len() != size_bytes * 2 {
        return Err(format!("OTLP {label} must be {size_bytes} bytes"));
    }
    let nibble = |byte: u8| -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(format!("OTLP {label} must be a hex string")),
        }
    };
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[high, low]| Ok((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;
    use serde_json::json;

    // Exhaustive: Every attribute variant survives JSON to protobuf conversion intact.
    #[test]
    fn span_conversion_preserves_every_emitted_field() -> Result<(), String> {
        let raw = json!({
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
                    { "stringValue": "x" }, { "intValue": 7 }
                ] } } }
            ]
        });
        let bytes = serde_json::to_vec(&raw).map_err(|e| e.to_string())?;
        let span = span_from_json(&bytes)?;
        let decoded = Span::decode(span.encode_to_vec().as_slice()).map_err(|e| e.to_string())?;
        assert_eq!(decoded, span);
        assert_eq!(span.trace_id, (0u8..16).collect::<Vec<_>>());
        assert_eq!(span.parent_span_id.len(), 8);
        assert_eq!(span.start_time_unix_nano, 1_767_225_600_000_000_000);
        assert_eq!(
            span.status,
            Some(Status {
                message: String::new(),
                code: 2
            })
        );
        let values: Vec<_> = span.attributes.iter().map(|kv| kv.value.clone()).collect();
        assert_eq!(
            values,
            [
                any_value::Value::String("[EMAIL]".into()),
                any_value::Value::Int(-42),
                any_value::Value::Bool(true),
                any_value::Value::Double(0.5),
                any_value::Value::Array(ArrayValue {
                    values: vec![
                        AnyValue {
                            value: Some(any_value::Value::String("x".into()))
                        },
                        AnyValue {
                            value: Some(any_value::Value::Int(7))
                        },
                    ],
                }),
            ]
            .map(|v| Some(AnyValue { value: Some(v) }))
        );
        Ok(())
    }

    // Regression: Malformed ids and values fail the batch instead of uploading uncorrelatable spans.
    #[test]
    fn span_conversion_rejects_malformed_ids_and_values() {
        for bad in [
            json!({ "traceId": "zz", "spanId": "a0a1a2a3a4a5a6a7" }),
            json!({ "traceId": "000102030405060708090a0b0c0d0e0g", "spanId": "a0a1a2a3a4a5a6a7" }),
            json!({ "traceId": "000102030405060708090a0b0c0d0e0f", "spanId": "a0a1a2a3a4a5a6a7",
                    "startTimeUnixNano": "-1" }),
            json!({ "traceId": "000102030405060708090a0b0c0d0e0f", "spanId": "a0a1a2a3a4a5a6a7",
                    "startTimeUnixNano": "1", "endTimeUnixNano": "1",
                    "attributes": [{ "key": "k", "value": { "mapValue": {} } }] }),
        ] {
            let bytes = serde_json::to_vec(&bad).unwrap_or_default();
            assert!(span_from_json(&bytes).is_err(), "{bad}");
        }
    }
}
