use crate::scope::Scope;
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Claude,
    Codex,
    Pi,
    Omp,
    Agy,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub tasks: u64,
    pub tool_calls: u64,
    pub failed_tool_calls: u64,
    pub retry_loops: u64,
    pub potentially_risky_actions: u64,
    pub potential_pii_outputs: u64,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub files: u32,
    pub missing_roots: u32,
    pub unreadable_entries: u32,
    pub unsupported_files: u32,
    pub invalid_records: u64,
    pub unsupported_records: u64,
    pub undated_records: u64,
    pub unmatched_tool_results: u64,
    pub unknown_tool_outcomes: u64,
    pub unresolved_tool_calls: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounded: Option<ScanBounds>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize)]
pub struct ScanBounds {
    pub oversized_records: u64,
    pub skipped_files: u32,
    pub traversal_limited: bool,
}

impl Coverage {
    pub(crate) fn bound(&mut self) -> &mut ScanBounds {
        self.bounded.get_or_insert_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema_version: u32,
    #[serde(serialize_with = "serialize_timestamp")]
    pub window_start: DateTime<Utc>,
    #[serde(serialize_with = "serialize_timestamp")]
    pub window_end_exclusive: DateTime<Utc>,
    pub claude: Counts,
    pub codex: Counts,
    pub pi: Counts,
    pub omp: Counts,
    pub agy: Counts,
    pub coverage: Coverage,
}

pub(crate) const AGENT_COUNT: usize = 5;

impl Report {
    pub(crate) fn agents(&self) -> [(&'static str, &Counts); AGENT_COUNT] {
        [
            ("Claude Code", &self.claude),
            ("Codex", &self.codex),
            ("pi", &self.pi),
            ("omp", &self.omp),
            ("Antigravity", &self.agy),
        ]
    }

    pub(crate) fn totals(&self) -> Counts {
        self.agents()
            .iter()
            .fold(Counts::default(), |mut total, (_, counts)| {
                total.tasks += counts.tasks;
                total.tool_calls += counts.tool_calls;
                total.failed_tool_calls += counts.failed_tool_calls;
                total.retry_loops += counts.retry_loops;
                total.potentially_risky_actions += counts.potentially_risky_actions;
                total.potential_pii_outputs += counts.potential_pii_outputs;
                total
            })
    }

    pub fn plain_text(&self, scope: &Scope) -> String {
        let mut output = format!(
            "gentrail / local scan\n{} — {} · UTC, end exclusive\nScope: {} · last 30 days · read-only\n\n",
            self.window_start.format("%Y-%m-%d"),
            self.window_end_exclusive.format("%Y-%m-%d"),
            scope.name(),
        );
        if self.coverage.bounded.is_some() {
            output.push_str("PARTIAL TOTALS · capacity limits reached. Coverage below.\n\n");
        }
        let total = self.totals();
        let rows: Vec<[String; 7]> = self
            .agents()
            .into_iter()
            .chain([("Total", &total)])
            .map(|(name, counts)| {
                [
                    name.to_owned(),
                    format_count(counts.tasks),
                    format_count(counts.tool_calls),
                    format_count(counts.failed_tool_calls),
                    format_count(counts.retry_loops),
                    format_count(counts.potentially_risky_actions),
                    format_count(counts.potential_pii_outputs),
                ]
            })
            .collect();
        let headers = ["Agent", "Tasks", "Calls", "Failed", "Loops", "Risky", "PII"];
        let mut widths = headers.map(str::len);
        for row in &rows {
            for (width, value) in widths.iter_mut().zip(row) {
                *width = (*width).max(value.len());
            }
        }
        for (index, row) in std::iter::once(headers.map(str::to_owned))
            .chain(rows)
            .enumerate()
        {
            if index == AGENT_COUNT + 1 {
                output.push('\n');
            }
            for (column, (value, width)) in row.iter().zip(widths).enumerate() {
                if column > 0 {
                    output.push_str("  ");
                    output.push_str(&format!("{value:>width$}"));
                } else {
                    output.push_str(&format!("{value:<width$}"));
                }
            }
            output.push('\n');
            if index == 0 {
                output.push_str(&widths.map(|width| "─".repeat(width)).join("  "));
                output.push('\n');
            }
        }
        let coverage = &self.coverage;
        output.push_str(&format!(
            "\nCoverage: {} files · {} missing roots · {} unreadable · {} unsupported files\nRecords: {} invalid · {} unsupported · {} undated\nOutcomes: {} unmatched · {} unknown · {} unresolved\n",
            coverage.files, coverage.missing_roots, coverage.unreadable_entries, coverage.unsupported_files,
            coverage.invalid_records, coverage.unsupported_records, coverage.undated_records,
            coverage.unmatched_tool_results, coverage.unknown_tool_outcomes, coverage.unresolved_tool_calls,
        ));
        if let Some(bounds) = &coverage.bounded {
            output.push_str(&format!(
                "Limits: {} oversized records · {} skipped files · traversal limited: {}\n",
                bounds.oversized_records, bounds.skipped_files, bounds.traversal_limited,
            ));
        }
        if !matches!(scope, Scope::User) {
            output.push_str("Antigravity has no repo/dir attribution.\n");
        }
        output.push_str(
            "Aggregate signals only. Risky actions and PII outputs are potential matches.\n",
        );
        output
    }
}

pub(crate) fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut formatted = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            formatted.push(',');
        }
        formatted.push(digit);
    }
    formatted
}

fn serialize_timestamp<S: serde::Serializer>(
    timestamp: &DateTime<Utc>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    // Go's RFC3339Nano omits trailing fractional zeros, not just groups of three.
    let formatted = timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let fraction_trimmed = formatted.trim_end_matches('Z').trim_end_matches('0');
    serializer.serialize_str(&format!("{}Z", fraction_trimmed.trim_end_matches('.')))
}
