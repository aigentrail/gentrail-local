//! Zero-DOM streaming JSONL deserializer for Claude, pi, and OMP transcripts.
//!
//! Borrows strings and raw tool-argument slices directly from the caller's
//! reusable line buffer and skips prose and thinking blocks via
//! `serde::de::IgnoredAny` without allocating heap DOM trees. Of a tool output it
//! only counts the characters.
use super::TokenCounts;
use engine::result_size::result_characters;
use serde::Deserialize;
use serde::de::{
    DeserializeSeed, Deserializer, IgnoredAny, IntoDeserializer, MapAccess, SeqAccess, Visitor,
    value::{MapAccessDeserializer, SeqAccessDeserializer},
};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

#[derive(Default)]
pub(super) enum OptStr<'a> {
    #[default]
    Missing,
    Str(Cow<'a, str>),
    Invalid,
}

impl OptStr<'_> {
    pub fn as_deref(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value.as_ref()),
            Self::Missing | Self::Invalid => None,
        }
    }

    pub fn checked(&self) -> Result<Option<&str>, ()> {
        match self {
            Self::Missing => Ok(None),
            Self::Str(value) => Ok(Some(value.as_ref())),
            Self::Invalid => Err(()),
        }
    }
}

macro_rules! ignore_json_values {
    ($fallback:expr; $($method:ident($ty:ty)),* $(,)?) => {
        $(
            fn $method<E: serde::de::Error>(self, _: $ty) -> Result<Self::Value, E> {
                Ok($fallback)
            }
        )*
    };
}

macro_rules! ignore_json_containers {
    ($fallback:expr) => {
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok($fallback)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok($fallback)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok($fallback)
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok($fallback)
        }
    };
}

impl<'de: 'a, 'a> Deserialize<'de> for OptStr<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OptStrVisitor;
        impl<'de> Visitor<'de> for OptStrVisitor {
            type Value = OptStr<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("optional string")
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(OptStr::Str(Cow::Borrowed(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptStr::Str(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptStr::Str(Cow::Owned(v)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptStr::Missing)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptStr::Missing)
            }
            ignore_json_values!(OptStr::Invalid; visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_f64(f64));
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptStr::Invalid)
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptStr::Invalid)
            }
        }
        deserializer.deserialize_any(OptStrVisitor)
    }
}

#[derive(Default, Deserialize)]
pub(super) struct FastLine<'a> {
    #[serde(rename = "type", default, borrow)]
    pub kind: OptStr<'a>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub id: Option<Cow<'a, str>>,
    #[serde(rename = "sessionId", default, borrow, deserialize_with = "de_opt_str")]
    pub session_id: Option<Cow<'a, str>>,
    /// Claude Code marks user messages that it added itself.
    #[serde(rename = "isMeta", default, deserialize_with = "de_lossy_bool")]
    pub is_meta: bool,
    #[serde(rename = "isSidechain", default, deserialize_with = "de_lossy_bool")]
    pub is_sidechain: bool,
    #[serde(rename = "is_sidechain", default, deserialize_with = "de_lossy_bool")]
    pub is_sidechain_snake: bool,
    #[serde(rename = "isSubagent", default, deserialize_with = "de_lossy_bool")]
    pub is_subagent_camel: bool,
    #[serde(rename = "is_subagent", default, deserialize_with = "de_lossy_bool")]
    pub is_subagent_snake: bool,
    #[serde(default, deserialize_with = "de_lossy_bool")]
    pub subagent: bool,
    #[serde(
        rename = "parentSession",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_session_camel: Option<Cow<'a, str>>,
    #[serde(
        rename = "parent_session",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_session_snake: Option<Cow<'a, str>>,
    #[serde(
        rename = "parentSessionId",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_session_id_camel: Option<Cow<'a, str>>,
    #[serde(
        rename = "parent_session_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_session_id_snake: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    pub cwd: OptStr<'a>,
    /// Why omp created this session from its parent. Absent in older files.
    #[serde(
        rename = "forkTrigger",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub fork_trigger: Option<Cow<'a, str>>,
    /// Only on omp's `model_usage` records. Kept raw so that another agent's
    /// field with the same name can't make a line unreadable.
    #[serde(default, borrow)]
    pub usage: Option<&'a RawValue>,
    /// Only on omp's `model_usage` records, and raw for the same reason.
    #[serde(rename = "stopReason", default, borrow)]
    pub stop_reason: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub purpose: Option<&'a RawValue>,
    /// Only on omp's `custom` records, and raw for the same reason.
    #[serde(rename = "customType", default, borrow)]
    pub custom_type: Option<&'a RawValue>,
    /// Who sent an omp message that has its own kind. Raw for the same reason.
    #[serde(default, borrow)]
    pub attribution: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub data: Option<&'a RawValue>,
    #[serde(
        rename = "parentToolCallId",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_tool_call_id_camel: Option<Cow<'a, str>>,
    #[serde(
        rename = "parent_tool_call_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_tool_call_id_snake: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub model: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    pub timestamp: Option<FastTimestamp<'a>>,
    #[serde(default, borrow)]
    pub message: Option<FastMessage<'a>>,
}

impl<'a> FastLine<'a> {
    pub fn subagent_flags(&self) -> bool {
        self.is_sidechain
            || self.is_sidechain_snake
            || self.is_subagent_camel
            || self.is_subagent_snake
            || self.subagent
    }

    pub fn is_session_header(&self) -> bool {
        matches!(self.kind.as_deref(), Some("session" | "session_meta"))
    }

    pub fn parent_session(&self) -> Option<&str> {
        if self.kind.as_deref() != Some("session") {
            return None;
        }
        [
            self.parent_session_camel.as_deref(),
            self.parent_session_snake.as_deref(),
            self.parent_session_id_camel.as_deref(),
            self.parent_session_id_snake.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find(|s| !s.trim().is_empty())
    }

    pub fn parent_tool_call_id(&self) -> Option<&str> {
        [
            self.parent_tool_call_id_camel.as_deref(),
            self.parent_tool_call_id_snake.as_deref(),
            self.message
                .as_ref()
                .and_then(|m| m.parent_tool_call_id_camel.as_deref()),
            self.message
                .as_ref()
                .and_then(|m| m.parent_tool_call_id_snake.as_deref()),
        ]
        .into_iter()
        .flatten()
        .find(|s| !s.trim().is_empty())
    }

    pub fn record_session_id(&self) -> Option<&str> {
        match self.kind.as_deref() {
            Some("session") => self.id.as_deref(),
            _ => self.session_id.as_deref(),
        }
        .filter(|s| !s.is_empty())
    }

    /// Whether a person sent this omp record in another way than as a message: with
    /// `/skill:<name>`, as a guest of a shared session, or from a side question. omp
    /// writes no user message for these. The local scan counts the same records.
    pub fn is_sent_request(&self) -> bool {
        self.kind.as_deref() == Some("custom_message")
            && self.attribution.is_some_and(|who| who.get() == r#""user""#)
            && self.custom_type.is_some_and(|kind| {
                matches!(
                    kind.get(),
                    r#""skill-prompt""# | r#""collab-prompt""# | r#""btw-inject""#
                )
            })
    }

    pub fn model_of<'r>(&'r self, message: &'r FastMessage<'_>) -> &'r str {
        message
            .model
            .as_deref()
            .or(self.model.as_deref())
            .unwrap_or("")
            .trim()
    }

    /// Tokens of a call that omp made outside the conversation, such as a
    /// session title, a web search or a compaction.
    pub fn supporting_usage(&self) -> Option<FastUsage> {
        if self.kind.as_deref() != Some("model_usage") {
            return None;
        }
        serde_json::from_str(self.usage?.get()).ok()
    }

    pub fn timestamp_ns(&self, fallback_ns: u64) -> u64 {
        self.timestamp
            .as_ref()
            .or_else(|| self.message.as_ref().and_then(|m| m.timestamp.as_ref()))
            .and_then(FastTimestamp::to_ns)
            .unwrap_or(fallback_ns)
    }
}

#[derive(Default, Deserialize)]
pub(super) struct FastMessage<'a> {
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub id: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub role: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub model: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    pub timestamp: Option<FastTimestamp<'a>>,
    #[serde(
        rename = "parentToolCallId",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_tool_call_id_camel: Option<Cow<'a, str>>,
    #[serde(
        rename = "parent_tool_call_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_tool_call_id_snake: Option<Cow<'a, str>>,
    #[serde(
        rename = "toolCallId",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub tool_call_id_camel: Option<Cow<'a, str>>,
    #[serde(
        rename = "tool_use_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub tool_use_id: Option<Cow<'a, str>>,
    #[serde(
        rename = "tool_call_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub tool_call_id_snake: Option<Cow<'a, str>>,
    #[serde(rename = "isError", default, deserialize_with = "de_lossy_bool")]
    pub is_error_camel: bool,
    #[serde(rename = "is_error", default, deserialize_with = "de_lossy_bool")]
    pub is_error_snake: bool,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub success: Option<bool>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub status: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub exit_code: Option<i64>,
    #[serde(rename = "exitCode", default, deserialize_with = "de_opt_i64")]
    pub exit_code_camel: Option<i64>,
    #[serde(default)]
    pub metadata: Object<FastOutcomeMeta>,
    #[serde(default)]
    pub error: FastErrorPresent,
    #[serde(default)]
    pub usage: Option<FastUsage>,
    /// Why the response ended. pi and omp write it for every model call.
    #[serde(
        rename = "stopReason",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub stop_reason: Option<Cow<'a, str>>,
    /// omp says who started a message, and whether it wrote the message itself.
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub attribution: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "de_lossy_bool")]
    pub synthetic: bool,
    #[serde(default, borrow)]
    pub content: Option<&'a RawValue>,
}

impl<'a> FastMessage<'a> {
    /// Whether omp says that a person wrote it.
    pub fn names_person(&self) -> bool {
        self.attribution.as_deref() == Some("user") && !self.synthetic
    }

    /// Whether a message with the user role is not from a person.
    pub fn is_from_agent(&self) -> bool {
        self.synthetic || self.attribution.as_deref() == Some("agent")
    }

    pub fn result_call_id(&self) -> Option<&str> {
        self.tool_call_id_camel
            .as_deref()
            .or(self.tool_use_id.as_deref())
            .or(self.tool_call_id_snake.as_deref())
    }

    /// Reads the tool blocks of `message.content`. A first-byte check keeps text and
    /// other values from a second JSON parse.
    pub fn parse_content(&self) -> FastContent<'a> {
        let Some(raw) = self.content else {
            return FastContent::Other;
        };
        let text = raw.get().trim_ascii_start();
        match text.as_bytes().first() {
            Some(b'"') => FastContent::Text {
                odd: replace_half_characters(text.as_bytes()).is_some(),
            },
            Some(b'[') => serde_json::from_str(text).unwrap_or(FastContent::Unreadable),
            _ => FastContent::Other,
        }
    }

    /// Whether releases up to 0.8.16 couldn't read a line with this message.
    pub fn is_odd(&self, content: &FastContent<'_>) -> bool {
        self.metadata.is_odd()
            || self
                .usage
                .as_ref()
                .is_some_and(|usage| usage.cache_creation.is_odd())
            || match content {
                FastContent::Text { odd } | FastContent::Blocks { odd, .. } => *odd,
                FastContent::Unreadable => true,
                FastContent::Other => false,
            }
    }

    /// Characters of text, for the content of a tool result.
    pub fn content_size(&self) -> Option<u64> {
        result_characters(self.content?.get())
    }

    pub fn failed(&self) -> bool {
        outcome_failed(
            self.is_error_camel,
            self.is_error_snake,
            self.success,
            self.status.as_deref(),
            self.exit_code,
            self.exit_code_camel,
            self.metadata.read(),
            self.error.0,
        )
    }
}

/// An object that isn't always one: some apps write a number or a text in its place.
/// The rest of the line is still good.
#[derive(Default)]
pub(super) enum Object<T> {
    #[default]
    Missing,
    Read(T),
    /// Releases up to 0.8.16 couldn't read a line with such a value.
    Odd,
}

impl<T> Object<T> {
    pub fn read(&self) -> Option<&T> {
        match self {
            Self::Read(object) => Some(object),
            Self::Missing | Self::Odd => None,
        }
    }

    pub fn is_odd(&self) -> bool {
        matches!(self, Self::Odd)
    }
}

/// With `arbitrary_precision`, `serde_json` hands over a number that doesn't fit into 64
/// bits, or has a fraction, as an object with this one key.
const NUMBER_KEY: &str = "$serde_json::private::Number";

/// An object whose first key is already read.
struct WithFirst<'de, M> {
    first: Option<Cow<'de, str>>,
    map: M,
}

impl<'de, M: MapAccess<'de>> MapAccess<'de> for WithFirst<'de, M> {
    type Error = M::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, M::Error> {
        match self.first.take() {
            Some(first) => seed.deserialize(first.into_deserializer()).map(Some),
            None => self.map.next_key_seed(seed),
        }
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, M::Error> {
        self.map.next_value_seed(seed)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let first = map.next_key::<Cow<'de, str>>()?;
                if first.as_deref() == Some(NUMBER_KEY) {
                    map.next_value::<IgnoredAny>()?;
                    return Ok(Object::Odd);
                }
                T::deserialize(MapAccessDeserializer::new(WithFirst { first, map }))
                    .map(Object::Read)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(Object::Missing)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(Object::Missing)
            }
            // Those releases took a list for the fields in their order.
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let object = T::deserialize(SeqAccessDeserializer::new(&mut seq))?;
                let mut is_longer = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    is_longer = true;
                }
                Ok(if is_longer {
                    Object::Odd
                } else {
                    Object::Read(object)
                })
            }
            ignore_json_values!(Object::Odd; visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_f64(f64), visit_str(&str));
        }
        deserializer.deserialize_any(ObjectVisitor(PhantomData))
    }
}

/// Replaces each half of a character that JSON writes as two `\u` escapes, such as an
/// emoji in a text that was cut in the middle. Without the other half it has no
/// meaning, and the parser refuses the whole line. `None` if there is no such half.
pub(super) fn replace_half_characters(json: &[u8]) -> Option<Vec<u8>> {
    let escape = |at: usize| {
        let hex = json.get(at..at + 6)?.strip_prefix(b"\\u")?;
        u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    };
    let mut replaced = None;
    let mut at = 0;
    while let Some(next) = json.get(at..)?.iter().position(|byte| *byte == b'\\') {
        at += next;
        at += match escape(at) {
            Some(0xD800..=0xDBFF) if matches!(escape(at + 6), Some(0xDC00..=0xDFFF)) => 12,
            Some(0xD800..=0xDFFF) => {
                replaced.get_or_insert_with(|| json.to_vec())[at..at + 6]
                    .copy_from_slice(b"\\ufffd");
                6
            }
            // The backslash and what it escapes.
            _ => 2,
        };
    }
    replaced
}

/// Whether `serde_json::Value` could read all of `json`. `IgnoredAny` doesn't tell: it
/// also passes over half characters, invalid UTF-8 and lists of any depth.
pub(super) fn is_whole_value(json: &[u8]) -> bool {
    struct Whole;
    impl<'de> Deserialize<'de> for Whole {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(WholeVisitor)
        }
    }
    struct WholeVisitor;
    impl<'de> Visitor<'de> for WholeVisitor {
        type Value = Whole;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any value")
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Whole)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<Whole>()?.is_some() {}
            Ok(Whole)
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            while map.next_entry::<Whole, Whole>()?.is_some() {}
            Ok(Whole)
        }
        ignore_json_values!(Whole; visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_f64(f64), visit_str(&str));
    }
    serde_json::from_slice::<Whole>(json).is_ok()
}

#[derive(Default, Deserialize)]
pub(super) struct FastOutcomeMeta {
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub exit_code: Option<i64>,
    #[serde(rename = "exitCode", default, deserialize_with = "de_opt_i64")]
    pub exit_code_camel: Option<i64>,
}

#[derive(Default, Deserialize)]
pub(super) struct FastCacheCreation {
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub ephemeral_5m_input_tokens: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub ephemeral_1h_input_tokens: Option<i64>,
}

#[derive(Default, Deserialize)]
pub(super) struct FastUsage {
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub input: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub input_tokens: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub output: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub output_tokens: Option<i64>,
    #[serde(rename = "cacheRead", default, deserialize_with = "de_opt_i64")]
    pub cache_read: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub cache_read_input_tokens: Option<i64>,
    #[serde(rename = "cacheWrite", default, deserialize_with = "de_opt_i64")]
    pub cache_write: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub cache_creation_input_tokens: Option<i64>,
    #[serde(default)]
    pub cache_creation: Object<FastCacheCreation>,
    /// What the agent itself recorded for the call, in USD.
    #[serde(default, deserialize_with = "de_recorded_cost")]
    pub cost: Option<f64>,
}

fn de_recorded_cost<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<f64>, D::Error> {
    struct IsTotal(bool);
    impl<'de> Deserialize<'de> for IsTotal {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct KeyVisitor;
            impl Visitor<'_> for KeyVisitor {
                type Value = IsTotal;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("cost field name")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(IsTotal(v == "total"))
                }
            }
            deserializer.deserialize_str(KeyVisitor)
        }
    }

    struct CostVisitor;
    impl<'de> Visitor<'de> for CostVisitor {
        type Value = Option<f64>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("recorded cost object")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut total = None;
            while let Some(IsTotal(is_total)) = map.next_key::<IsTotal>()? {
                if is_total {
                    let raw = map.next_value::<&'de RawValue>()?;
                    total = raw
                        .get()
                        .parse::<f64>()
                        .ok()
                        .filter(|usd| usd.is_finite() && *usd >= 0.0);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(total)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        ignore_json_values!(None; visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_f64(f64), visit_str(&str));
    }
    deserializer.deserialize_any(CostVisitor)
}

impl FastUsage {
    pub fn counts(&self) -> TokenCounts {
        let known = |count: Option<i64>| count.map(|n| n.max(0));
        let (cache_write_5m, cache_write_1h) = match self.cache_creation.read() {
            Some(split) => (
                known(split.ephemeral_5m_input_tokens),
                known(split.ephemeral_1h_input_tokens),
            ),
            None => (
                known(self.cache_write.or(self.cache_creation_input_tokens)),
                None,
            ),
        };
        TokenCounts {
            input: known(self.input.or(self.input_tokens)),
            output: known(self.output.or(self.output_tokens)),
            cache_read: known(self.cache_read.or(self.cache_read_input_tokens)),
            cache_write_5m,
            cache_write_1h,
        }
    }
}

#[derive(Default, Deserialize)]
pub(super) struct FastBlock<'a> {
    #[serde(rename = "type", default, borrow, deserialize_with = "de_opt_str")]
    pub kind: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub id: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub name: Option<Cow<'a, str>>,
    #[serde(
        rename = "tool_use_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub tool_use_id: Option<Cow<'a, str>>,
    #[serde(
        rename = "parentToolCallId",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_tool_call_id_camel: Option<Cow<'a, str>>,
    #[serde(
        rename = "parent_tool_call_id",
        default,
        borrow,
        deserialize_with = "de_opt_str"
    )]
    pub parent_tool_call_id_snake: Option<Cow<'a, str>>,
    /// The output of a `tool_result`.
    #[serde(default, borrow)]
    pub content: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub arguments: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub input: Option<&'a RawValue>,
    #[serde(rename = "isError", default, deserialize_with = "de_lossy_bool")]
    pub is_error_camel: bool,
    #[serde(rename = "is_error", default, deserialize_with = "de_lossy_bool")]
    pub is_error_snake: bool,
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub success: Option<bool>,
    #[serde(default, borrow, deserialize_with = "de_opt_str")]
    pub status: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub exit_code: Option<i64>,
    #[serde(rename = "exitCode", default, deserialize_with = "de_opt_i64")]
    pub exit_code_camel: Option<i64>,
    #[serde(default)]
    pub metadata: Object<FastOutcomeMeta>,
    #[serde(default)]
    pub error: FastErrorPresent,
}

impl<'a> FastBlock<'a> {
    pub fn failed(&self) -> bool {
        outcome_failed(
            self.is_error_camel,
            self.is_error_snake,
            self.success,
            self.status.as_deref(),
            self.exit_code,
            self.exit_code_camel,
            self.metadata.read(),
            self.error.0,
        )
    }

    pub fn parent_tool_call_id(&self) -> Option<&str> {
        self.parent_tool_call_id_camel
            .as_deref()
            .or(self.parent_tool_call_id_snake.as_deref())
    }
}

pub(super) enum FastContent<'a> {
    Text {
        odd: bool,
    },
    Blocks {
        has_text: bool,
        odd: bool,
        blocks: Vec<(usize, FastBlock<'a>)>,
    },
    Unreadable,
    Other,
}

impl FastContent<'_> {
    pub fn has_text(&self) -> bool {
        matches!(
            self,
            Self::Text { .. } | Self::Blocks { has_text: true, .. }
        )
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for FastContent<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ContentVisitor<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for ContentVisitor<'a> {
            type Value = FastContent<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("message content")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let (mut has_text, mut odd) = (false, false);
                let mut blocks = Vec::new();
                let mut idx = 0usize;
                while let Some(block) = seq.next_element::<Object<FastBlock<'de>>>()? {
                    odd |= !matches!(&block, Object::Read(block) if !block.metadata.is_odd());
                    if let Object::Read(block) = block {
                        match block.kind.as_deref() {
                            Some("text") => has_text = true,
                            Some("tool_use" | "toolCall" | "tool_result") => {
                                blocks.push((idx, block));
                            }
                            _ => {}
                        }
                    }
                    idx += 1;
                }
                Ok(FastContent::Blocks {
                    has_text,
                    odd,
                    blocks,
                })
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FastContent::Other)
            }
            ignore_json_values!(FastContent::Other; visit_bool(bool), visit_i64(i64), visit_u64(u64), visit_f64(f64), visit_str(&str));
        }
        deserializer.deserialize_any(ContentVisitor(PhantomData))
    }
}

pub(super) enum FastTimestamp<'a> {
    Str(Cow<'a, str>),
    Num(u64),
    Other,
}

impl FastTimestamp<'_> {
    pub fn to_ns(&self) -> Option<u64> {
        match self {
            Self::Str(s) => {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s)
                    && let Some(ns) = dt.timestamp_nanos_opt()
                    && ns > 0
                {
                    return Some(ns as u64);
                }
                scale_epoch(s.parse::<u64>().ok()?)
            }
            Self::Num(n) => scale_epoch(*n),
            Self::Other => None,
        }
    }
}

fn scale_epoch(epoch: u64) -> Option<u64> {
    let scale = match epoch {
        100_000_000_000_000_000.. => 1,
        100_000_000_000_000.. => 1_000,
        100_000_000_000.. => 1_000_000,
        1_000_000_000.. => 1_000_000_000,
        _ => return None,
    };
    Some(epoch.saturating_mul(scale))
}

impl<'de: 'a, 'a> Deserialize<'de> for FastTimestamp<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TsVisitor<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for TsVisitor<'a> {
            type Value = FastTimestamp<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("timestamp")
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Str(Cow::Borrowed(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Str(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Str(Cow::Owned(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Num(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(u64::try_from(v).map_or(FastTimestamp::Other, FastTimestamp::Num))
            }
            ignore_json_values!(FastTimestamp::Other; visit_f64(f64), visit_bool(bool));
            ignore_json_containers!(FastTimestamp::Other);
        }
        deserializer.deserialize_any(TsVisitor(PhantomData))
    }
}

#[derive(Default)]
pub(super) struct FastErrorPresent(pub bool);

impl<'de> Deserialize<'de> for FastErrorPresent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ErrVisitor;
        impl<'de> Visitor<'de> for ErrVisitor {
            type Value = FastErrorPresent;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("error value")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(false))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(false))
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(!v.trim().is_empty()))
            }
            ignore_json_values!(FastErrorPresent(true); visit_i64(i64), visit_u64(u64), visit_f64(f64));
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FastErrorPresent(true))
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut non_empty = false;
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    non_empty = true;
                }
                Ok(FastErrorPresent(non_empty))
            }
        }
        deserializer.deserialize_any(ErrVisitor)
    }
}

#[allow(clippy::too_many_arguments)]
fn outcome_failed(
    is_error_camel: bool,
    is_error_snake: bool,
    success: Option<bool>,
    status: Option<&str>,
    exit_code: Option<i64>,
    exit_code_camel: Option<i64>,
    meta: Option<&FastOutcomeMeta>,
    error_present: bool,
) -> bool {
    is_error_camel
        || is_error_snake
        || success == Some(false)
        || matches!(status, Some("failed" | "error"))
        || exit_code.is_some_and(|c| c != 0)
        || exit_code_camel.is_some_and(|c| c != 0)
        || meta.is_some_and(|m| {
            m.exit_code.is_some_and(|c| c != 0) || m.exit_code_camel.is_some_and(|c| c != 0)
        })
        || error_present
}

pub(super) fn de_opt_str<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error> {
    Ok(match OptStr::deserialize(deserializer)? {
        OptStr::Str(value) => Some(value),
        OptStr::Missing | OptStr::Invalid => None,
    })
}

fn de_opt_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<bool>, D::Error> {
    struct BoolVisitor;
    impl<'de> Visitor<'de> for BoolVisitor {
        type Value = Option<bool>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("optional bool")
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        ignore_json_values!(None; visit_str(&str), visit_i64(i64), visit_u64(u64), visit_f64(f64));
        ignore_json_containers!(None);
    }
    deserializer.deserialize_any(BoolVisitor)
}

pub(super) fn de_lossy_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(de_opt_bool(deserializer)?.unwrap_or(false))
}

fn de_opt_i64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    struct I64Visitor;
    impl<'de> Visitor<'de> for I64Visitor {
        type Value = Option<i64>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("optional integer")
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(i64::try_from(v).ok())
        }
        ignore_json_values!(None; visit_f64(f64), visit_bool(bool), visit_str(&str));
        ignore_json_containers!(None);
    }
    deserializer.deserialize_any(I64Visitor)
}
