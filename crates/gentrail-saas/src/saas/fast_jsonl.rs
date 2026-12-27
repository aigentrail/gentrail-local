//! Zero-DOM streaming JSONL deserializer for Claude, pi, and OMP transcripts.
//!
//! Borrows strings and raw tool-argument slices directly from the caller's
//! reusable line buffer and skips prose and thinking blocks via
//! `serde::de::IgnoredAny` without allocating heap DOM trees. Of a tool output it
//! only counts the characters.
use super::TokenCounts;
use gentrail_core::result_size::result_characters;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::fmt;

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
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptStr::Invalid)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptStr::Invalid)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptStr::Invalid)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptStr::Invalid)
            }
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
    pub metadata: Option<FastOutcomeMeta>,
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
    #[serde(default, borrow)]
    pub content: Option<Content<'a>>,
}

impl<'a> FastMessage<'a> {
    pub fn result_call_id(&self) -> Option<&str> {
        self.tool_call_id_camel
            .as_deref()
            .or(self.tool_use_id.as_deref())
            .or(self.tool_call_id_snake.as_deref())
    }

    pub fn content(&self) -> Option<&FastContent<'a>> {
        self.content.as_ref().map(|content| &content.parsed)
    }

    pub fn has_user_prompt(&self) -> bool {
        self.role.as_deref() == Some("user")
            && matches!(
                self.content(),
                Some(FastContent::Text) | Some(FastContent::Blocks { has_text: true, .. })
            )
    }

    pub fn failed(&self) -> bool {
        outcome_failed(
            self.is_error_camel,
            self.is_error_snake,
            self.success,
            self.status.as_deref(),
            self.exit_code,
            self.exit_code_camel,
            self.metadata.as_ref(),
            self.error.0,
        )
    }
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
    pub cache_creation: Option<FastCacheCreation>,
    /// What the agent itself recorded for the call, in USD.
    #[serde(default, deserialize_with = "de_recorded_cost")]
    pub cost: Option<f64>,
}

fn de_recorded_cost<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<f64>, D::Error> {
    let cost = serde_json::Value::deserialize(deserializer)?;
    Ok(cost["total"].as_f64().filter(|usd| *usd >= 0.0))
}

impl FastUsage {
    pub fn counts(&self) -> TokenCounts {
        let known = |count: Option<i64>| count.map(|n| n.max(0));
        let (cache_write_5m, cache_write_1h) = match &self.cache_creation {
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
    pub metadata: Option<FastOutcomeMeta>,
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
            self.metadata.as_ref(),
            self.error.0,
        )
    }

    pub fn parent_tool_call_id(&self) -> Option<&str> {
        self.parent_tool_call_id_camel
            .as_deref()
            .or(self.parent_tool_call_id_snake.as_deref())
    }
}

pub(super) struct Content<'a> {
    raw: &'a RawValue,
    parsed: FastContent<'a>,
}

impl Content<'_> {
    /// Characters of text, for the content of a tool result.
    pub fn size(&self) -> Option<u64> {
        result_characters(self.raw.get())
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Content<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?;
        let parsed = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        Ok(Self { raw, parsed })
    }
}

pub(super) enum FastContent<'a> {
    Text,
    Blocks {
        has_text: bool,
        blocks: Vec<(usize, FastBlock<'a>)>,
    },
    Other,
}

impl<'de: 'a, 'a> Deserialize<'de> for FastContent<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ContentVisitor<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for ContentVisitor<'a> {
            type Value = FastContent<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("message content")
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FastContent::Text)
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                _: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(FastContent::Text)
            }
            fn visit_string<E: serde::de::Error>(self, _: String) -> Result<Self::Value, E> {
                Ok(FastContent::Text)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut has_text = false;
                let mut blocks = Vec::new();
                let mut idx = 0usize;
                while let Some(block) = seq.next_element::<FastBlock<'de>>()? {
                    match block.kind.as_deref() {
                        Some("text") => has_text = true,
                        Some("tool_use" | "toolCall" | "tool_result") => {
                            blocks.push((idx, block));
                        }
                        _ => {}
                    }
                    idx += 1;
                }
                Ok(FastContent::Blocks { has_text, blocks })
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FastContent::Other)
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FastContent::Other)
            }
        }
        deserializer.deserialize_any(ContentVisitor(std::marker::PhantomData))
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
        struct TsVisitor<'a>(std::marker::PhantomData<&'a ()>);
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
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Other)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Other)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Other)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(FastTimestamp::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FastTimestamp::Other)
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FastTimestamp::Other)
            }
        }
        deserializer.deserialize_any(TsVisitor(std::marker::PhantomData))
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
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(true))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(true))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FastErrorPresent(true))
            }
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
    struct StrVisitor;
    impl<'de> Visitor<'de> for StrVisitor {
        type Value = Option<Cow<'de, str>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("optional string")
        }
        fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Some(Cow::Borrowed(v)))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v.to_owned())))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v)))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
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
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }
    deserializer.deserialize_any(StrVisitor)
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
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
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
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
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
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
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
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }
    deserializer.deserialize_any(I64Visitor)
}
