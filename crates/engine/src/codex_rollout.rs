//! Convert native Codex rollout events into the same tool/usage records as
//! message-based harnesses. Never forward prompts, tool output or patch text.
use crate::risk::SentKinds;
use crate::source::{LimitWindow, PlanLimit};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

/// Codex 0.153 and later writes a `token_usage_record` line when a response ends, and
/// a `token_count` event after the tool calls of that response. The event names no
/// response, so the order decides: the next event of the turn belongs to the record.
/// Either line can be missing. A remote compaction never gets an event, a killed session
/// loses it, and older versions only write events. The event of an interrupted turn can
/// still come in a later one, because Codex keeps the totals in memory.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Rollout {
    model: String,
    total: i64,
    previous: Option<Tokens>,
    /// The last recorded response, while its event can still come.
    open: Option<Open>,
    /// The turn of the last record, as a hash.
    turn: Option<u64>,
    /// Hashes of the latest response IDs.
    responses: VecDeque<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Open {
    model: String,
    tokens: Tokens,
    /// Whether the turn was interrupted after the record.
    #[serde(default)]
    aborted: bool,
}

/// The prompts of the open turn. A turn can have a prompt as a `user_message` event, as
/// an item, or in both forms.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Prompts(VecDeque<(u64, i32)>);

const PROMPTS_MAX: usize = 64;

impl Prompts {
    /// Whether this isn't the other form of a prompt that counted already.
    pub(crate) fn is_new(&mut self, text: &str, is_item: bool) -> bool {
        let (text, step) = (key(text), if is_item { -1 } else { 1 });
        if let Some((_, more)) = self.0.iter_mut().find(|(known, _)| *known == text) {
            // Above zero there are more events than items, below zero more items.
            let is_new = *more * step >= 0;
            *more += step;
            return is_new;
        }
        if self.0.len() == PROMPTS_MAX {
            self.0.pop_front();
        }
        self.0.push_back((text, step));
        true
    }
}

fn key(id: &str) -> u64 {
    let digest = Sha256::digest(id.as_bytes());
    u64::from_le_bytes(std::array::from_fn(|index| digest[index]))
}

const RESPONSES_MAX: usize = 1024;

/// The kinds of lines and events that `Rollout` needs to count the usage.
pub const USAGE_KINDS: [&str; 8] = [
    "turn_context",
    "token_usage_record",
    "token_count",
    "task_started",
    "turn_started",
    "task_complete",
    "turn_complete",
    "turn_aborted",
];

/// Set on the usage of an event that belongs to an earlier `token_usage_record`.
pub const RECORDED: &str = "gentrailRecorded";
/// The model that the events of the turn have. It can differ from the model that the
/// response used.
pub const TURN_MODEL: &str = "gentrailTurnModel";

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct Tokens {
    input: i64,
    cached: i64,
    output: i64,
    write: i64,
}

impl Tokens {
    fn read(u: &Value) -> Self {
        let count = |k: &str| u[k].as_i64().unwrap_or_default().max(0);
        Self {
            input: count("input_tokens"),
            cached: count("cached_input_tokens"),
            output: count("output_tokens"),
            write: count("cache_write_input_tokens"),
        }
    }

    /// Codex counts cached reads and cache writes as input, and reasoning as output.
    fn message(self, model: &str) -> Value {
        let cached = self.cached.min(self.input);
        json!({
            "role": "assistant", "model": model,
            "usage": {"input": self.input - cached, "output": self.output,
                      "cacheRead": cached, "cacheWrite": self.write}
        })
    }

    fn total(self, usage: &Value) -> i64 {
        usage["total_tokens"]
            .as_i64()
            .unwrap_or_else(|| self.input.saturating_add(self.output))
    }

    fn difference(self, prev: Self) -> Self {
        Self {
            input: (self.input - prev.input).max(0),
            cached: (self.cached - prev.cached).max(0),
            output: (self.output - prev.output).max(0),
            write: (self.write - prev.write).max(0),
        }
    }
}

pub use crate::pii::CODEX_ARG_KEYS as ARG_KEYS;

/// The plan and its limits in a `token_count` event. Credit balances and spending
/// limits stay out.
pub(crate) fn plan_limit(payload: &Value, recorded_at: DateTime<Utc>) -> Option<PlanLimit> {
    let limits = payload["rate_limits"].as_object()?;
    let label = |key: &str| {
        let label = limits.get(key)?.as_str()?;
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        (!label.is_empty() && label.len() <= 40 && label.chars().all(plain))
            .then(|| label.to_owned())
    };
    // Codex decides which window is the primary one, so only the length says
    // whether it is the 5-hour or the weekly one.
    let windows = ["primary", "secondary"].into_iter().filter_map(|key| {
        let window = limits.get(key)?;
        let used = window["used_percent"]
            .as_f64()
            .filter(|used| *used >= 0.0)?;
        Some(LimitWindow {
            window_minutes: window["window_minutes"].as_u64(),
            used_basis_points: (used * 100.0).round() as u64,
            resets_at: window["resets_at"]
                .as_i64()
                .and_then(|seconds| DateTime::from_timestamp(seconds, 0)),
        })
    });
    let limit = PlanLimit {
        plan: label("plan_type"),
        limit: label("limit_id"),
        recorded_at,
        windows: windows.collect(),
    };
    // An event that repeats an old state with a new time must not hide a newer one.
    let outdated = limit
        .windows
        .iter()
        .any(|window| window.resets_at.is_some_and(|reset| reset <= recorded_at));
    let empty = limit.plan.is_none() && limit.windows.is_empty();
    (!outdated && !empty).then_some(limit)
}

/// The field of a call for the names in `SentKinds`.
pub const RISK_KINDS: &str = "gentrailRiskKinds";

fn args(payload: &Value) -> Value {
    let args = payload.get("arguments").or_else(|| payload.get("action"));
    let parsed;
    let raw = match args {
        Some(Value::String(raw)) => {
            parsed = serde_json::from_str::<Value>(raw).unwrap_or_default();
            &parsed
        }
        Some(obj) => obj,
        None => return json!({}),
    };
    // Codex MCP tools accept arbitrary fields. Only pass recognized command
    // fields to the normal redactor. In particular never forward raw inputs.
    let mut out = serde_json::Map::new();
    for &key in ARG_KEYS {
        if let Some(v) = raw.get(key) {
            out.insert(key.into(), v.clone());
        }
    }
    Value::Object(out)
}

impl Rollout {
    /// Goes on after `total` tokens, with the model of the open turn.
    pub fn after(model: &str, total: u64) -> Self {
        Self {
            model: model.to_owned(),
            total: i64::try_from(total).unwrap_or(i64::MAX),
            ..Self::default()
        }
    }

    /// Whether a `token_count` event can still follow for the last recorded response.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    fn end_turn(&mut self) {
        self.open.take_if(|open| !open.aborted);
        self.turn = None;
    }

    /// Always observe metadata and cumulative counters, including pre-window
    /// events. Repeated notifications and records do not represent new calls.
    pub fn message(&mut self, record: &Value, selected: bool, include_args: bool) -> Option<Value> {
        let kind = record["type"].as_str()?;
        let p = &record["payload"];
        match (kind, p["type"].as_str().unwrap_or_default()) {
            ("turn_context", _) => {
                let turn = p["turn_id"].as_str().map(key);
                if self.turn.is_some() && turn.is_some() && turn != self.turn {
                    self.end_turn();
                }
                if let Some(model) = p["model"].as_str().filter(|s| !s.is_empty()) {
                    self.model = model.to_owned();
                }
                None
            }
            ("event_msg", "task_started" | "turn_started" | "task_complete" | "turn_complete") => {
                self.end_turn();
                None
            }
            ("event_msg", "turn_aborted") => {
                if let Some(open) = &mut self.open {
                    open.aborted = true;
                }
                self.end_turn();
                None
            }
            ("token_usage_record", _) => {
                if let Some(id) = p["response_id"].as_str().filter(|id| !id.is_empty()) {
                    let id = key(id);
                    if self.responses.contains(&id) {
                        return None;
                    }
                    if self.responses.len() == RESPONSES_MAX {
                        self.responses.pop_front();
                    }
                    self.responses.push_back(id);
                }
                let tokens = Tokens::read(&p["usage"]);
                let model = p["model"].as_str().filter(|m| !m.trim().is_empty());
                let model = model.unwrap_or(&self.model).to_owned();
                self.turn = p["turn_id"].as_str().map(key);
                let message = tokens.message(&model);
                self.open = (tokens != Tokens::default()).then_some(Open {
                    model,
                    tokens,
                    aborted: false,
                });
                (selected && self.is_open()).then_some(message)
            }
            ("event_msg", "token_count") => {
                let info = p["info"].as_object()?;
                let last = info.get("last_token_usage").filter(|u| u.is_object());
                let cumulative = info.get("total_token_usage").filter(|u| u.is_object());
                let (mut delta, mut rise) = (None, None);
                if let Some(totals) = cumulative {
                    let t = Tokens::read(totals);
                    let total = t.total(totals);
                    if total > 0 {
                        if total <= self.total {
                            return None;
                        }
                        let before = std::mem::replace(&mut self.total, total);
                        // A first cumulative value may include prior turns or a
                        // resumed context. Only infer a delta with a baseline.
                        if let Some(prev) = self.previous.replace(t) {
                            delta = Some(t.difference(prev));
                            rise = Some(total - before);
                        }
                    }
                }
                let tokens = last.map(Tokens::read).or(delta)?;
                // An estimate of the context has a total only.
                if tokens == Tokens::default() {
                    return None;
                }
                let model = [p.get("model"), info.get("model")]
                    .into_iter()
                    .filter_map(|m| m?.as_str())
                    .find(|m| !m.trim().is_empty())
                    .unwrap_or(&self.model);
                // Other numbers that explain the whole rise of the total belong to
                // another response, which has no record. In a later turn, they also do
                // if the rise isn't known.
                let explains = last.is_some_and(|last| rise == Some(tokens.total(last)));
                let recorded = self.open.take().filter(|open| {
                    open.tokens == tokens || !(explains || open.aborted && rise.is_none())
                });
                let message = match recorded {
                    Some(open) => {
                        let mut message = open.tokens.message(&open.model);
                        message[RECORDED] = true.into();
                        message[TURN_MODEL] = model.into();
                        message
                    }
                    None => tokens.message(model),
                };
                selected.then_some(message)
            }
            ("response_item", op @ ("function_call" | "custom_tool_call" | "local_shell_call"))
                if selected =>
            {
                let name = p["name"].as_str().filter(|n| !n.is_empty()).unwrap_or(op);
                let mut call = json!({"type": "toolCall", "name": name,
                                      "id": p["call_id"], "arguments": {}});
                if include_args {
                    call["arguments"] = args(p);
                    // The script of a custom tool stays here. Only the names of
                    // the kinds of risky commands in it are sent.
                    let raw = ["input", "arguments", "action"]
                        .iter()
                        .find_map(|key| p.get(key).filter(|value| !value.is_null()));
                    call[RISK_KINDS] = SentKinds::names(name, raw).into();
                }
                Some(json!({"role": "assistant", "content": [call]}))
            }
            ("response_item", "function_call_output" | "custom_tool_call_output") if selected => {
                // Native tools may use an MCP result object or serialize that
                // object into a string. Never export the output itself.
                let raw = &p["output"];
                let decoded = raw
                    .as_str()
                    .filter(|s| s.trim_start().starts_with('{'))
                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                let result = decoded.as_ref().unwrap_or(raw);
                let failed = tool_failed(p)
                    || tool_failed(result)
                    || crate::result_size::exit_code(p.get("output")).is_some_and(|code| code != 0);
                if !failed
                    && raw.is_null()
                    && p["status"] != "completed"
                    && p["success"] != true
                    && p["is_error"] != false
                    && p["isError"] != false
                {
                    return None;
                }
                let size = crate::result_size::result_characters(&raw.to_string());
                Some(
                    json!({"role": "toolResult", "toolCallId": p["call_id"], "isError": failed,
                            "resultCharacters": size}),
                )
            }
            _ => None,
        }
    }
}

pub fn tool_failed(response: &Value) -> bool {
    response["isError"] == true
        || response["is_error"] == true
        || response["success"] == false
        || matches!(response["status"].as_str(), Some("failed" | "error"))
        || ["exit_code", "exitCode"].iter().any(|key| {
            response[key].as_i64().is_some_and(|code| code != 0)
                || response["metadata"][key]
                    .as_i64()
                    .is_some_and(|code| code != 0)
        })
        || match &response["error"] {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(o) => !o.is_empty(),
            _ => true,
        }
}
