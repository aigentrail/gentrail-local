//! Tool-argument filtering and PII/secret redaction for transcript and OTLP emitters.

use serde_json::{Value, json};
use std::sync::OnceLock;

// The same allowlist protects Codex live policy requests, live results, and history.
pub const CODEX_ARG_KEYS: &[&str] = &["cmd", "command", "sql", "query", "statement"];

// Lowercase letters and digits only, matching the normalized input keys.
const DROPPED_ARG_KEYS: &[&str] = &[
    "content",
    "newstring",
    "oldstring",
    "newtext",
    "oldtext",
    "edits",
    "prompt",
    "text",
    "body",
    "message",
    "messages",
    "html",
    "markdown",
    "patch",
    "input",
    "code",
    "description",
    "notes",
    "data",
    "contents",
    "newsource",
    "oldsource",
    "filecontent",
    "filecontents",
    "oldcontent",
    "newcontent",
    "plan",
    "todos",
    "question",
    "questions",
    "answer",
    "systemprompt",
    "userprompt",
    "systeminstructions",
    "instructions",
    "summary",
    "comment",
    "valuetext",
    "inputtext",
    "patchtext",
    // Antigravity file edits.
    "codecontent",
    "replacementcontent",
    "targetcontent",
    "instruction",
];

static HEREDOC_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static LONG_DOUBLE_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static LONG_SINGLE_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static HOME_PATH_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static TILDE_PATH_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();

pub fn cached_regex(
    cell: &'static OnceLock<Option<regex::Regex>>,
    pattern: &str,
) -> Option<&'static regex::Regex> {
    cell.get_or_init(|| regex::Regex::new(pattern).ok())
        .as_ref()
}

pub fn sanitize_arg_string(raw: &str, max_chars: usize) -> String {
    let masked = mask_arg_string(raw);
    if masked.chars().count() > max_chars {
        masked.chars().take(max_chars).collect()
    } else {
        masked
    }
}

/// Replaces long quoted text, paths in the home directory and private data.
pub(crate) fn mask_arg_string(raw: &str) -> String {
    let mut value = std::borrow::Cow::Borrowed(raw);
    if memchr::memmem::find(value.as_bytes(), b"<<").is_some()
        && let Some(re) = cached_regex(
            &HEREDOC_RE,
            r#"(?s)<<-?\s*['"]?(?:EOF|EOT|END|HEREDOC|PY|SQL|JSON|MD|TXT)['"]?([^\n]*)\n.*?\n\s*(?:EOF|EOT|END|HEREDOC|PY|SQL|JSON|MD|TXT)\b"#,
        )
        && let std::borrow::Cow::Owned(replaced) = re.replace_all(&value, "<<…${1}")
    {
        value = std::borrow::Cow::Owned(replaced);
    }
    if value.len() >= 42
        && memchr::memchr(b'"', value.as_bytes()).is_some()
        && let Some(re) = cached_regex(&LONG_DOUBLE_RE, r#""[^"]{40,}""#)
        && let std::borrow::Cow::Owned(replaced) = re.replace_all(&value, "\"…\"")
    {
        value = std::borrow::Cow::Owned(replaced);
    }
    if value.len() >= 42
        && memchr::memchr(b'\'', value.as_bytes()).is_some()
        && let Some(re) = cached_regex(&LONG_SINGLE_RE, r"'[^']{40,}'")
        && let std::borrow::Cow::Owned(replaced) = re.replace_all(&value, "'…'")
    {
        value = std::borrow::Cow::Owned(replaced);
    }
    if memchr::memchr(b'/', value.as_bytes()).is_some()
        && (memchr::memmem::find(value.as_bytes(), b"/Users/").is_some()
            || memchr::memmem::find(value.as_bytes(), b"/home/").is_some())
        && let Some(re) = cached_regex(
            &HOME_PATH_RE,
            r#"(?:/Users|/home)/[^/\s"']+((?:/[^\s"']*)*)"#,
        )
        && let std::borrow::Cow::Owned(replaced) = re.replace_all(&value, "~/…")
    {
        value = std::borrow::Cow::Owned(replaced);
    }
    if memchr::memmem::find(value.as_bytes(), b"~/").is_some()
        && let Some(re) = cached_regex(&TILDE_PATH_RE, r#"~(/[^\s"']*)+"#)
        && let std::borrow::Cow::Owned(replaced) = re.replace_all(&value, "~/…")
    {
        value = std::borrow::Cow::Owned(replaced);
    }
    crate::detect::redact_cow(value).unwrap_or_else(|_| "[redacted]".into())
}

fn arg_key_policy(client: &str, key: &str) -> Option<(bool, usize)> {
    if key.len() > 128 || (client == "codex" && !CODEX_ARG_KEYS.contains(&key)) {
        return None;
    }
    let mut compact_buf = [0u8; 128];
    let mut compact_len = 0usize;
    for &b in key.as_bytes() {
        if b.is_ascii_alphanumeric() {
            compact_buf[compact_len] = b.to_ascii_lowercase();
            compact_len += 1;
        }
    }
    if compact_len == 0 {
        return None;
    }
    let compact = std::str::from_utf8(&compact_buf[..compact_len]).unwrap_or("");
    if DROPPED_ARG_KEYS.contains(&compact)
        || [
            "password",
            "passwd",
            "authorization",
            "cookie",
            "apikey",
            "token",
            "secret",
            "privatekey",
            "credential",
        ]
        .iter()
        .any(|needle| compact.contains(needle))
    {
        return None;
    }
    let is_cmd = key.eq_ignore_ascii_case("command")
        || key.eq_ignore_ascii_case("cmd")
        || key.eq_ignore_ascii_case("script")
        || key.eq_ignore_ascii_case("query")
        || key.eq_ignore_ascii_case("sql")
        || key.eq_ignore_ascii_case("statement");
    let limit = if is_cmd { 400 } else { 160 };
    Some((is_cmd, limit))
}

pub fn sanitize_tool_args(client: &str, args: &Value) -> Value {
    sanitize_args(client, args, |_, command, limit| {
        sanitize_arg_string(command, limit)
    })
}

pub(crate) fn sanitize_args(
    client: &str,
    args: &Value,
    shorten_command: impl Fn(&str, &str, usize) -> String,
) -> Value {
    let Some(map) = args.as_object() else {
        return json!({});
    };
    let mut out = serde_json::Map::new();
    for (k, v) in map {
        if out.len() >= 24 {
            break;
        }
        let Some((is_cmd, limit)) = arg_key_policy(client, k) else {
            continue;
        };
        match v {
            Value::String(s) if is_cmd => {
                out.insert(k.clone(), Value::String(shorten_command(k, s, limit)));
            }
            Value::String(s) => {
                out.insert(k.clone(), Value::String(sanitize_arg_string(s, limit)));
            }
            Value::Array(arr) if is_cmd => {
                let joined = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                out.insert(k.clone(), Value::String(shorten_command(k, &joined, limit)));
            }
            Value::Number(_) | Value::Bool(_) => {
                out.insert(k.clone(), v.clone());
            }
            _ => {}
        }
    }
    Value::Object(out)
}

/// Stream-parse and sanitize a top-level tool-argument JSON object directly
/// from an `io::Read` source, skipping dropped content keys (`CodeContent`,
/// `content`, `patch`, etc.) via `IgnoredAny` without allocating them.
pub fn sanitize_tool_args_from_reader(client: &str, reader: impl std::io::Read) -> Value {
    let mut de = serde_json::Deserializer::from_reader(std::io::BufReader::new(reader));
    sanitize_tool_args_with_de(client, &mut de)
}

/// Zero-`BufReader` specialization of [`sanitize_tool_args_from_reader`] for
/// in-memory JSON slices (such as `RawValue` tool arguments in JSONL records).
pub fn sanitize_tool_args_from_slice(client: &str, bytes: &[u8]) -> Value {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    sanitize_tool_args_with_de(client, &mut de)
}

fn sanitize_tool_args_with_de<'de, R: serde_json::de::Read<'de>>(
    client: &str,
    de: &mut serde_json::Deserializer<R>,
) -> Value {
    use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct CmdArrayVisitor;
    impl<'de> Visitor<'de> for CmdArrayVisitor {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("command argument array")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            struct OptStr;
            impl<'de> Visitor<'de> for OptStr {
                type Value = Option<String>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("optional string element")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(Some(v.to_owned()))
                }
                fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                    Ok(Some(v))
                }
                fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_seq<S: SeqAccess<'de>>(self, mut s: S) -> Result<Self::Value, S::Error> {
                    while s.next_element::<IgnoredAny>()?.is_some() {}
                    Ok(None)
                }
                fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Self::Value, M::Error> {
                    while m.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    Ok(None)
                }
            }
            struct OptStrSeed;
            impl<'de> DeserializeSeed<'de> for OptStrSeed {
                type Value = Option<String>;
                fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                    d.deserialize_any(OptStr)
                }
            }

            let mut joined = String::new();
            let mut overflowed = false;
            while let Some(item) = seq.next_element_seed(OptStrSeed)? {
                let Some(part) = item else { continue };
                if overflowed {
                    continue;
                }
                if !joined.is_empty() {
                    joined.push(' ');
                }
                if joined.len().saturating_add(part.len()) > crate::TEXT_BYTES_MAX {
                    overflowed = true;
                } else {
                    joined.push_str(&part);
                }
            }
            if overflowed {
                Ok("[redacted]".to_owned())
            } else {
                Ok(joined)
            }
        }
    }

    struct KeptValueSeed {
        is_cmd: bool,
        limit: usize,
    }
    impl<'de> DeserializeSeed<'de> for KeptValueSeed {
        type Value = Option<Value>;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> Visitor<'de> for KeptValueSeed {
        type Value = Option<Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("tool argument value")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(Value::String(sanitize_arg_string(v, self.limit))))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(Value::String(sanitize_arg_string(&v, self.limit))))
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(Value::Bool(v)))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(Value::Number(v.into())))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(Value::Number(v.into())))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
            Ok(serde_json::Number::from_f64(v).map(Value::Number))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if self.is_cmd {
                let joined = CmdArrayVisitor.visit_seq(seq)?;
                Ok(Some(Value::String(sanitize_arg_string(
                    &joined, self.limit,
                ))))
            } else {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            // Preserve `serde_json`'s arbitrary_precision number representation if encountered.
            let mut single_num: Option<serde_json::Number> = None;
            let mut count = 0usize;
            while let Some(k) = map.next_key::<String>()? {
                count += 1;
                if count == 1 && k == "$serde_json::private::Number" {
                    let s: String = map.next_value()?;
                    single_num = s.parse::<serde_json::Number>().ok();
                } else {
                    single_num = None;
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
            if count == 1
                && let Some(num) = single_num
            {
                return Ok(Some(Value::Number(num)));
            }
            Ok(None)
        }
    }

    struct RootVisitor<'a> {
        client: &'a str,
    }
    impl<'de> Visitor<'de> for RootVisitor<'_> {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("tool argument JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(k) = map.next_key::<String>()? {
                if out.len() >= 24 && out.keys().next_back().is_some_and(|last| &k > last) {
                    let _ = map.next_value::<IgnoredAny>()?;
                    continue;
                }
                if let Some((is_cmd, limit)) = arg_key_policy(self.client, &k) {
                    if let Some(val) = map.next_value_seed(KeptValueSeed { is_cmd, limit })? {
                        out.insert(k, val);
                        if out.len() > 24
                            && let Some(last) = out.keys().next_back().cloned()
                        {
                            out.remove(&last);
                        }
                    }
                } else {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(Value::Object(out))
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(json!({}))
        }
    }

    match de.deserialize_any(RootVisitor { client }) {
        Ok(val) => {
            if de.end().is_ok() {
                val
            } else {
                json!({})
            }
        }
        Err(_) => json!({}),
    }
}
