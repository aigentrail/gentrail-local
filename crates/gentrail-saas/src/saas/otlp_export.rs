//! Aggregate scan report OTLP/HTTP JSON trace payload building and export.

use super::{Connection, attr_int, attr_str, hex_id, http_agent, receipts};
use gentrail_core::report::Report;
use serde_json::{Value, json};

/// Builds a standard OTLP/HTTP JSON `ExportTraceServiceRequest` from a scanned `Report`.
/// Contains only aggregate & per-project metrics (zero raw transcript strings).
pub fn build_otlp_payload(report: &Report, conn: &Connection) -> Value {
    let start_ns = report
        .window_start
        .timestamp_nanos_opt()
        .unwrap_or(0)
        .max(0) as u64;
    let end_ns = report
        .window_end_exclusive
        .timestamp_nanos_opt()
        .unwrap_or(0)
        .max(0) as u64;
    let trace_id = hex_id(
        &format!(
            "{}:{}:{}",
            conn.agent_id,
            report.window_start.to_rfc3339(),
            report.window_end_exclusive.to_rfc3339()
        ),
        16,
    );

    let mut spans = Vec::new();
    for (source, counts) in report.sources() {
        if counts.tool_calls == 0 && counts.tasks == 0 {
            continue;
        }
        let span_id = hex_id(&format!("{trace_id}:source:{}", source.identity().0), 8);
        spans.push(json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": format!("gentrail.scan.{}", source.identity().0),
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                attr_str("aigentrail.agent.id", &conn.agent_id),
                attr_str("gen_ai.agent.id", &conn.agent_id),
                attr_str("agent.name", &conn.client),
                attr_str("gen_ai.agent.name", &conn.client),
                attr_str("session.id", &format!("{trace_id}:{span_id}")),
                attr_str("gen_ai.operation.name", "invoke_agent"),
                attr_str("gentrail.source", source.identity().0),
                attr_int("gentrail.tasks", counts.tasks as i64),
                attr_int("gentrail.tool_calls", counts.tool_calls as i64),
                attr_int("gentrail.failed_tool_calls", counts.failed_tool_calls as i64),
                attr_int("gentrail.retry_loops", counts.retry_loops as i64),
                attr_int("gentrail.risky_actions", counts.potentially_risky_actions as i64),
                attr_int("gentrail.pii_outputs", counts.potential_pii_outputs as i64),
                attr_int("gentrail.pii_tool_call_inputs", counts.tool_call_pii_inputs as i64),
            ],
            "status": { "code": 1 }
        }));
    }

    for (project, m) in &report.projects {
        let usage = m.usage();
        let span_id = hex_id(&format!("{trace_id}:project:{project}"), 8);
        let models = m.models.iter().cloned().collect::<Vec<_>>().join(",");
        let mut span = json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": format!("gentrail.project.{project}"),
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                attr_str("aigentrail.agent.id", &conn.agent_id),
                attr_str("gen_ai.agent.id", &conn.agent_id),
                attr_str("agent.name", &conn.client),
                attr_str("gen_ai.agent.name", &conn.client),
                attr_str("session.id", &format!("{trace_id}:{span_id}")),
                attr_str("gen_ai.operation.name", "invoke_agent"),
                attr_str("gentrail.project", project),
                attr_int("gentrail.sessions", i64::from(m.sessions)),
                attr_int("gentrail.tool_calls", m.tool_calls as i64),
                attr_int("gentrail.failed_tool_calls", m.failed_tool_calls as i64),
                attr_int("gentrail.duration_ms", m.duration_ms as i64),
                attr_int("gentrail.sub_agents", i64::from(m.sub_agents)),
                attr_str("gen_ai.request.model", &models),
            ],
            "status": { "code": 1 }
        });
        // Leave out unknown totals. The server would read a zero as a known value.
        if let Some(attributes) = span["attributes"].as_array_mut() {
            if let Some(tokens) = usage.tokens {
                attributes.extend([
                    attr_int("gen_ai.usage.input_tokens", tokens.input as i64),
                    attr_int("gen_ai.usage.output_tokens", tokens.output as i64),
                    attr_int("gen_ai.usage.cache_read_tokens", tokens.cache_read as i64),
                ]);
            }
            if let Some(micros) = usage.cost_micros {
                attributes.push(attr_int("gentrail.estimated_cost_micros", micros as i64));
            }
        }
        spans.push(span);
    }

    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    attr_str("service.name", "gentrail-local"),
                    attr_str("aigentrail.agent.id", &conn.agent_id),
                    attr_str("gen_ai.agent.id", &conn.agent_id),
                    attr_str("agent.name", &conn.client),
                    attr_str("gen_ai.agent.name", &conn.client),
                    attr_str("gentrail.agent_id", &conn.agent_id),
                    attr_str("gentrail.client", &conn.client),
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "gentrail.local.otlp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "spans": spans
            }]
        }]
    })
}

/// Exports OTLP/HTTP JSON traces to `POST <ingest>/v1/traces`.
pub fn export_otlp_traces(conn: &Connection, report: &Report) -> Result<usize, String> {
    conn.validate()?;
    let payload = build_otlp_payload(report, conn);
    let span_count = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .map_or(0, Vec::len);
    if span_count == 0 {
        return Ok(0);
    }
    let body = serde_json::to_vec(&payload).map_err(|e| format!("encode OTLP payload: {e}"))?;
    let mut resp = http_agent()
        .post(&conn.trace_url())
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(body)
        .map_err(|e| format!("OTLP export failed: {e}"))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(receipts::read(&mut resp, span_count)?.accepted)
    } else {
        Err(format!("OTLP ingest rejected with HTTP {status}"))
    }
}
