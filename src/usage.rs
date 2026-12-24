//! Token and spend totals. Every page and the JSON output read them here. A total
//! that the logs don't support is `None` with a reason, never zero.
use crate::report::{CostSavingsSummary, ProjectMetrics, Report, format_count};

pub(crate) struct Usage {
    pub tokens: Option<u64>,
    pub cost_micros: Option<u64>,
    pub savings: Option<CostSavingsSummary>,
    /// Why a total is missing.
    pub note: Option<String>,
}

impl Usage {
    pub(crate) fn tokens_text(&self) -> String {
        self.tokens.map_or_else(|| "unknown".into(), format_count)
    }

    pub(crate) fn cost_text(&self) -> String {
        self.cost_micros.map_or_else(|| "unknown".into(), usd)
    }

    pub(crate) fn savings_text(&self) -> String {
        self.savings.map_or_else(
            || "unknown".into(),
            |savings| usd(savings.total_savings_micros),
        )
    }
}

/// A small amount must not read as free.
fn usd(micros: u64) -> String {
    if (1..10_000).contains(&micros) {
        "<$0.01".into()
    } else {
        format!("${:.2}", micros as f64 / 1_000_000.0)
    }
}

impl ProjectMetrics {
    pub(crate) fn usage(&self) -> Usage {
        let tokens = self
            .input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens);
        let tokens = (tokens > 0).then_some(tokens);
        let cost_micros = tokens.map(|_| self.estimated_cost_micros);
        Usage {
            tokens,
            cost_micros,
            savings: cost_micros.map(|_| self.cost_savings()),
            note: tokens
                .is_none()
                .then(|| "These logs have no token counts that Gentrail can read.".into()),
        }
    }
}

impl Report {
    pub(crate) fn usage(&self) -> Usage {
        let mut total = ProjectMetrics::default();
        for metrics in self.projects.values() {
            total.merge(metrics);
        }
        let mut usage = total.usage();
        if self.projects.is_empty() {
            usage.note = Some("This report has no project data. Rescan to update it.".into());
        }
        usage
    }
}
