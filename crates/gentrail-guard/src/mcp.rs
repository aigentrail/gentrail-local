use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value, json};

use gentrail_core::scope::Scope;

const PROTOCOL_VERSION: &str = "2025-11-25";
const MESSAGE_BYTES_MAX: usize = 1 << 20;

pub fn run(home: &Path, scope: &Scope) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = stdout.lock();
    run_io(home, scope, reader, writer)
}

fn run_io<R: BufRead, W: Write>(
    home: &Path,
    scope: &Scope,
    mut reader: R,
    mut writer: W,
) -> Result<(), String> {
    let mut line_buf = Vec::new();
    loop {
        line_buf.clear();
        let mut limited = std::io::Read::take(&mut reader, MESSAGE_BYTES_MAX as u64 + 1);
        let size = limited
            .read_until(b'\n', &mut line_buf)
            .map_err(|_| "cannot read MCP input")?;
        if size == 0 {
            break;
        }
        if size > MESSAGE_BYTES_MAX {
            if !line_buf.ends_with(b"\n") {
                reader
                    .skip_until(b'\n')
                    .map_err(|_| "cannot read MCP input")?;
            }
            write_json(
                &mut writer,
                &jsonrpc_error(Value::Null, -32600, "request exceeds 1 MiB limit"),
            )?;
            continue;
        }
        let trimmed = line_buf.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }

        let response = handle_raw_message(home, scope, trimmed);
        if let Some(resp) = response {
            write_json(&mut writer, &resp)?;
        }
    }
    Ok(())
}

fn write_json<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    serde_json::to_writer(&mut *writer, value)
        .map_err(|_| "failed to serialize MCP response".to_owned())?;
    writer
        .write_all(b"\n")
        .map_err(|_| "failed to write MCP response".to_owned())?;
    writer
        .flush()
        .map_err(|_| "failed to flush MCP response".to_owned())
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn handle_raw_message(home: &Path, scope: &Scope, raw: &[u8]) -> Option<Value> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Some(jsonrpc_error(Value::Null, -32700, "invalid UTF-8"));
    };
    let req: JsonRpcRequest = match serde_json::from_str(text) {
        Ok(parsed) => parsed,
        Err(_) => return Some(jsonrpc_error(Value::Null, -32700, "parse error")),
    };
    if req.jsonrpc != "2.0" {
        return Some(jsonrpc_error(
            req.id.unwrap_or(Value::Null),
            -32600,
            "invalid jsonrpc version",
        ));
    }

    // Notifications (no id) produce no JSON-RPC response.
    let id = req.id?;
    if !id.is_string() && !id.is_number() {
        return Some(jsonrpc_error(Value::Null, -32600, "invalid id"));
    }
    let protocol = match req.params["protocolVersion"].as_str() {
        Some(v @ ("2024-11-05" | "2025-03-26" | "2025-06-18")) => v,
        _ => PROTOCOL_VERSION,
    };

    match req.method.as_str() {
        "initialize" => Some(jsonrpc_ok(
            id,
            json!({
                "protocolVersion": protocol,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "gentrail-local",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => Some(handle_tool_call(home, scope, id, &req.params)),
        _ => Some(jsonrpc_error(id, -32601, "method not found")),
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "latest_findings",
            "description": "Read saved aggregate findings and recommendations for this scope. No session evidence or new scan.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "run_scan",
            "description": "Run a fresh 30-day local pre-scan across detected agent sessions and return aggregate counts, recommendations, and a compact evidence packet.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["repo", "dir", "user"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "check_pii",
            "description": "Detect built-in PII kinds and byte spans in supplied text without echoing input text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        },
        {
            "name": "redact_pii",
            "description": "Redact built-in PII in supplied text locally without network calls.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        },
        {
            "name": "evaluate_cel",
            "description": "Evaluate a supplied CEL expression against a supplied JSON event object.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expression": { "type": "string" },
                    "event": { "type": "object" }
                },
                "required": ["expression", "event"],
                "additionalProperties": false
            }
        },
        {
            "name": "replay_rule",
            "description": "Replay a proposed CEL rule against local session history to measure exact match counts and blast radius before installing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expression": { "type": "string" }
                },
                "required": ["expression"],
                "additionalProperties": false
            }
        }
    ])
}

fn handle_tool_call(home: &Path, scope: &Scope, id: Value, params: &Value) -> Value {
    let Some(obj) = params.as_object() else {
        return jsonrpc_error(id, -32602, "invalid params");
    };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "missing tool name");
    };
    let args = obj.get("arguments").cloned().unwrap_or_else(|| json!({}));

    let Some(fields) = args.as_object() else {
        return jsonrpc_error(id, -32602, "expected object arguments");
    };
    let allowed: &[&str] = match name {
        "latest_findings" => &[],
        "run_scan" => &["scope"],
        "check_pii" | "redact_pii" => &["text"],
        "evaluate_cel" => &["event", "expression"],
        "replay_rule" => &["expression"],
        _ => return jsonrpc_error(id, -32602, "unknown tool"),
    };
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return jsonrpc_error(id, -32602, "unexpected tool arguments");
    }
    let result = match name {
        "latest_findings" => tool_latest_findings(home, scope),
        "run_scan" => tool_run_scan(home, scope, &args),
        "check_pii" => tool_check_pii(&args),
        "redact_pii" => tool_redact_pii(&args),
        "evaluate_cel" => tool_evaluate_cel(&args),
        "replay_rule" => tool_replay_rule(home, &args),
        _ => return jsonrpc_error(id, -32602, "unknown tool"),
    };

    match result {
        Ok(payload) => {
            let text = payload.to_string();
            jsonrpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }),
            )
        }
        Err(message) => jsonrpc_ok(
            id,
            json!({
                "content": [{ "type": "text", "text": message }],
                "isError": true
            }),
        ),
    }
}

fn tool_check_pii(args: &Value) -> Result<Value, String> {
    let text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument: text".to_owned())?;
    let findings = gentrail_pii::detect(text)?;
    Ok(json!({
        "count": findings.len(),
        "findings": findings
    }))
}

fn tool_redact_pii(args: &Value) -> Result<Value, String> {
    let text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument: text".to_owned())?;
    let redacted = gentrail_pii::redact(text)?;
    Ok(json!({ "redacted": redacted }))
}

fn tool_evaluate_cel(args: &Value) -> Result<Value, String> {
    let expression = args
        .get("expression")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument: expression".to_owned())?;
    let event = args
        .get("event")
        .filter(|v| v.is_object())
        .ok_or_else(|| "missing object argument: event".to_owned())?;
    let compiled =
        gentrail_cel::Matcher::from_expression(expression).map_err(|_| "invalid CEL expression")?;
    let matched = compiled
        .matches(event)
        .map_err(|_| "cannot evaluate CEL expression")?;
    Ok(json!({ "matched": matched }))
}

#[cfg(unix)]
fn tool_latest_findings(home: &Path, scope: &Scope) -> Result<Value, String> {
    let unavailable = json!({"available":false,"scope":scope.name()});
    let Some(mut connection) =
        gentrail_core::history::open_readonly(home, MESSAGE_BYTES_MAX as i32)?
    else {
        return Ok(unavailable);
    };
    let tx = connection
        .transaction()
        .map_err(|_| "cannot read saved findings")?;
    let has_tables:u32=tx.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('recommendation_scans','scan_reports','recommendation_state')",[],|row|row.get(0)).map_err(|_|"cannot read saved findings")?;
    if has_tables != 3 {
        return Ok(unavailable);
    }
    let Some(mut analysis) = gentrail_core::recommendation_state::saved_report(&tx, scope, None)
        .map_err(|_| "cannot read saved findings")?
    else {
        return Ok(unavailable);
    };
    gentrail_core::analysis::withhold(&mut analysis);
    let recommendations=analysis.recommendations.iter().map(|item| json!({"id":item.id,"title":item.title,"count":item.count,"state":item.state,"action":item.action,"agent":item.agent})).collect::<Vec<_>>();
    Ok(
        json!({"available":true,"scope":scope.name(),"report":analysis.report,"recommendations":recommendations}),
    )
}

#[cfg(not(unix))]
fn tool_latest_findings(_home: &Path, scope: &Scope) -> Result<Value, String> {
    Ok(json!({"available":false,"scope":scope.name()}))
}

fn tool_run_scan(home: &Path, default_scope: &Scope, args: &Value) -> Result<Value, String> {
    let scan_scope = match args.get("scope").and_then(Value::as_str) {
        None => default_scope.clone(),
        Some("user") => Scope::User,
        Some("repo") => Scope::resolve("repo")?,
        Some("dir") => Scope::resolve("dir")?,
        Some(_) => return Err("scope must be repo, dir, or user".into()),
    };
    let end = gentrail_core::scan::window_end(None)?;
    let selection = gentrail_core::scan::Selection::new(
        scan_scope.clone(),
        end,
        gentrail_core::report::Source::ALL.to_vec(),
        None,
    )?;
    let analysis = selection.analyze(home, &|_| {})?;
    let recommendations = analysis
        .recommendations
        .iter()
        .map(|item| {
            json!({
                "id": item.id,
                "title": item.title,
                "count": item.count,
                "sessions": item.sessions,
                "state": item.state,
                "action": item.action,
                "agent": item.agent,
            })
        })
        .collect::<Vec<_>>();
    let evidence_packet = gentrail_core::llm_scan::build_evidence_packet(&analysis, home);
    Ok(json!({
        "scope": scan_scope.name(),
        "report": analysis.report,
        "usage": analysis.report.usage_json(),
        "evidence_packet": evidence_packet,
        "recommendations": recommendations,
    }))
}

fn tool_replay_rule(home: &Path, args: &Value) -> Result<Value, String> {
    let expression = args
        .get("expression")
        .and_then(Value::as_str)
        .ok_or("missing expression")?;
    let res = crate::replay::replay_cel(home, expression)?;
    serde_json::to_value(res).map_err(|e| format!("encode replay result: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(home: &Path, scope: &Scope, input: &str) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        run_io(home, scope, io::Cursor::new(input.as_bytes()), &mut out)?;
        let text = String::from_utf8(out).map_err(|_| "non-utf8 output".to_owned())?;
        let mut responses = Vec::new();
        for line in text.lines() {
            let val: Value =
                serde_json::from_str(line).map_err(|_| "invalid json output".to_owned())?;
            responses.push(val);
        }
        Ok(responses)
    }

    // Integration: Exercise the MCP handshake through the framed transport.
    #[test]
    fn initialize_notifications_ping_and_tools_list() -> Result<(), Box<dyn std::error::Error>> {
        let home = tempfile::tempdir()?;
        let scope = Scope::User;
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
        );
        let responses = roundtrip(home.path(), &scope, input)?;
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"], json!({}));
        assert_eq!(responses[2]["id"], 3);
        assert_eq!(
            responses[2]["result"]["tools"].as_array().map(Vec::len),
            Some(6)
        );
        // Must not create .gentrail or history.db.
        assert!(!home.path().join(".gentrail").exists());
        Ok(())
    }

    // Integration: A read-only MCP request must leave an empty home untouched.
    #[test]
    fn latest_findings_is_read_only_and_never_creates_database()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = tempfile::tempdir()?;
        let scope = Scope::User;
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latest_findings","arguments":{}}}"#,
            "\n"
        );
        let responses = roundtrip(home.path(), &scope, input)?;
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["result"]["isError"], false);
        let text = responses[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing text")?;
        let payload: Value = serde_json::from_str(text)?;
        assert_eq!(payload["available"], false);
        assert!(!home.path().join(".gentrail").exists());
        Ok(())
    }

    // Integration: Check disclosure at the serialized MCP response boundary.
    #[test]
    fn pii_redact_and_cel_tools_keep_secrets_private() -> Result<(), Box<dyn std::error::Error>> {
        let home = tempfile::tempdir()?;
        let scope = Scope::User;
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_pii","arguments":{"text":"Email alice@example.com"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"redact_pii","arguments":{"text":"Email alice@example.com"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"evaluate_cel","arguments":{"expression":"e.tool_name == 'bash'","event":{"tool_name":"bash"}}}}"#,
            "\n",
        );
        let responses = roundtrip(home.path(), &scope, input)?;
        assert_eq!(responses.len(), 3);

        let check_text = responses[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing check text")?;
        assert!(!check_text.contains("alice@example.com"));
        let check_payload: Value = serde_json::from_str(check_text)?;
        assert_eq!(check_payload["count"], 1);

        let redact_text = responses[1]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing redact text")?;
        assert!(!redact_text.contains("alice@example.com"));
        assert!(redact_text.contains("[EMAIL]"));

        let cel_text = responses[2]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing cel text")?;
        let cel_payload: Value = serde_json::from_str(cel_text)?;
        assert_eq!(cel_payload["matched"], true);
        Ok(())
    }

    // Integration: Recover safely from invalid or oversized MCP input frames.
    #[test]
    fn rejects_malformed_unknown_and_oversized_requests() -> Result<(), Box<dyn std::error::Error>>
    {
        let home = tempfile::tempdir()?;
        let scope = Scope::User;
        let oversized = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"params\":\"{}\"}}\n",
            "x".repeat(MESSAGE_BYTES_MAX + 32)
        );
        let input = format!(
            "not-json secret@example.com\n{{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"unknown/method\"}}\n{oversized}"
        );
        let responses = roundtrip(home.path(), &scope, &input)?;
        assert_eq!(responses.len(), 4);
        assert_eq!(responses[0]["error"]["code"], -32700);
        assert!(!responses[0].to_string().contains("secret@example.com"));
        assert_eq!(responses[1]["error"]["code"], -32600);
        assert_eq!(responses[2]["error"]["code"], -32601);
        assert_eq!(responses[3]["error"]["code"], -32600);
        Ok(())
    }
}
