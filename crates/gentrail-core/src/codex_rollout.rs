//! Convert native Codex rollout events into the same tool/usage records as
//! message-based harnesses. Never forward prompts, tool output or patch text.
use crate::risk::SentKinds;
use crate::source::{LimitWindow, PlanLimit};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Rollout {
    model: String,
    total: i64,
    previous: Option<Tokens>,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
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
    /// Always observe metadata and cumulative counters, including pre-window
    /// events. Repeated token_count notifications do not represent new calls.
    pub fn message(&mut self, record: &Value, selected: bool, include_args: bool) -> Option<Value> {
        let kind = record["type"].as_str()?;
        let p = &record["payload"];
        match (kind, p["type"].as_str().unwrap_or_default()) {
            ("turn_context", _) => {
                if let Some(model) = p["model"].as_str().filter(|s| !s.is_empty()) {
                    self.model = model.to_owned();
                }
                None
            }
            ("event_msg", "token_count") => {
                let info = p["info"].as_object()?;
                let last = info.get("last_token_usage").filter(|u| u.is_object());
                let cumulative = info.get("total_token_usage").filter(|u| u.is_object());
                let mut delta = None;
                if let Some(totals) = cumulative {
                    let t = Tokens::read(totals);
                    let total = totals["total_tokens"]
                        .as_i64()
                        .unwrap_or_else(|| t.input.saturating_add(t.output));
                    if total > 0 {
                        if total <= self.total {
                            return None;
                        }
                        self.total = total;
                        // A first cumulative value may include prior turns or a
                        // resumed context. Only infer a delta with a baseline.
                        delta = self.previous.replace(t).map(|prev| t.difference(prev));
                    }
                }
                if !selected {
                    return None;
                }
                let tokens = last.map(Tokens::read).or(delta)?;
                let model = [p.get("model"), info.get("model")]
                    .into_iter()
                    .filter_map(|m| m?.as_str())
                    .find(|m| !m.trim().is_empty())
                    .unwrap_or(&self.model);
                // Codex input already includes cached reads. Output includes
                // reasoning, and cache writes are already billed as input.
                let cached = tokens.cached.min(tokens.input);
                Some(json!({
                    "role": "assistant", "model": model,
                    "usage": {"input": tokens.input - cached, "output": tokens.output,
                              "cacheRead": cached, "cacheWrite": tokens.write}
                }))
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
                    call[RISK_KINDS] = raw.map(|raw| SentKinds::of(name, raw).to_string()).into();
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
